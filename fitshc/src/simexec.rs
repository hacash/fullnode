//! T6: the SimChain adapter — implements the runner's [`ExecChain`] on top
//! of `simcore::sim::simchain::SimChain`.
//!
//! Write-set decoding (BUILD-TEST-PLAN T7, §10.9): each receipt carries the
//! settled write set WITH the replaced (`before`) values, and the adapter
//! turns that write set directly into the five lock-file change classes
//! (HAC / SAT / HACD / asset balances, contract storage, contract edition)
//! through [`classify_change`] — no full-disk snapshot diff. Multi-block
//! advances net-merge their per-block write sets (first `before` / last
//! `after` per key, sorted) so the records stay identical to the retired
//! whole-window diff. The state-key namespaces: `0x0b` balance, `0xca`
//! contract edition, `0xcd` contract KV. `0x0a` (tx-exist) and bookkeeping
//! keys are ignored. `disk_entries()` survives only for the failure dump.

/// Accumulated write set per key: (first value, latest value).
type NetMap = BTreeMap<Vec<u8>, (Option<Vec<u8>>, Option<Vec<u8>>)>;

use std::collections::BTreeMap;
use std::sync::Arc;

use field::{Address, Amount, Decode};
use simcore::sim::simchain::{SimChain, SimReceipt, SimWrite};
use vm::Value;
use vm::{ContractAddress, VmLog};

use crate::runner::{ChangeRecord, ExecChain, LogRecord, Receipt};

pub struct SimExec {
    pub chain: SimChain,
    /// T7: --debug mode — the chain relaxes the contract-log scalar check and
    /// receipt log parts render printable bytes as text (so a `log('t', ..)`
    /// part shows `t [2, 4]` instead of 0x hex).
    debug_logs: bool,
}

impl SimExec {
    pub fn new(chain: SimChain) -> Self {
        SimExec {
            chain,
            debug_logs: false,
        }
    }

    /// T7: turn the debug-log relaxation on (see [`SimChain::set_debug_logs`]).
    pub fn set_debug_logs(&mut self, on: bool) {
        self.debug_logs = on;
        self.chain.set_debug_logs(on);
    }

    /// Build the chain from a state.json prelude (height/author/balances/
    /// storage) with the run's name table. `None` = the empty default
    /// (height 0, zero author).
    pub fn from_state_json(
        json: Option<&str>,
        names: &std::collections::HashMap<String, Address>,
    ) -> Result<Self, String> {
        let chain = match json {
            Some(text) if !text.trim().is_empty() => {
                SimChain::with_state_json(text, names).map_err(|e| format!("state.json: {e}"))?
            }
            _ => SimChain::new().map_err(|e| format!("sim chain: {e}"))?,
        };
        let mut exec = SimExec {
            chain,
            debug_logs: false,
        };
        exec.chain
            .set_next_timestamp(crate::plan::DEFAULT_BASE_TIMESTAMP);
        Ok(exec)
    }

    /// PLAN T2 (BUILD-TEST-PLAN §10.4): like [`Self::from_state_json`], but
    /// the state.json world (storage credits / KV height stamps) is written
    /// at `base_height` while the state.json's own height stays the semantic
    /// anchor.  `fitshc test` passes `H.saturating_sub(k + 1)` (H = state.json
    /// height, k = the blocks the section's prelude consumes: deploy
    /// transactions plus advance blocks — BTP T6) so the prelude blocks land
    /// at H−k ..= H−1 and the first test block executes AT H — the height
    /// history stays monotonic (the fork rewind is gone).
    pub fn from_state_json_at(
        json: Option<&str>,
        names: &std::collections::HashMap<String, Address>,
        base_height: u64,
    ) -> Result<Self, String> {
        let chain = match json {
            Some(text) if !text.trim().is_empty() => {
                SimChain::with_state_json_at(text, names, base_height)
                    .map_err(|e| format!("state.json: {e}"))?
            }
            _ => SimChain::new().map_err(|e| format!("sim chain: {e}"))?,
        };
        let mut exec = SimExec {
            chain,
            debug_logs: false,
        };
        // W1: fitshc test/call stamp from DEFAULT_BASE_TIMESTAMP, not the
        // simcore origin — one counter for prelude + root after seeding.
        exec.chain
            .set_next_timestamp(crate::plan::DEFAULT_BASE_TIMESTAMP);
        Ok(exec)
    }
}

impl SimExec {
    /// V9: services handle without reaching through `.chain`.
    pub fn services(&self) -> std::sync::Arc<dyn base::ExecutionServices> {
        self.chain.services()
    }

    /// V7/V9: assign a harness VM with an explicit diag level.
    pub fn assign_vm(&self, height: u64, diag: base::VmDiagLevel) -> Option<Box<dyn base::Vm>> {
        self.chain.assign_vm_with_diag(height, diag)
    }

    /// V9: frozen read view over settled disk.
    pub fn read_view(&self) -> base::StateChunkRef {
        self.chain.read_view()
    }

    /// V9: contract storage object lookup.
    pub fn contract_sto(
        &self,
        address: &vm::ContractAddress,
    ) -> sys::Ret<Option<vm::contract::ContractSto>> {
        self.chain.contract_sto(address)
    }

    /// V9 / W1: next transaction timestamp (allocating).
    pub fn alloc_timestamp(&mut self) -> u64 {
        self.chain.alloc_timestamp()
    }

    /// W1: seed the shared timestamp counter.
    pub fn set_next_timestamp(&mut self, ts: u64) {
        self.chain.set_next_timestamp(ts);
    }

    /// V9: current height (also on [`crate::runner::ExecChain`]).
    pub fn height(&self) -> u64 {
        self.chain.height()
    }

    /// V9: account balance read.
    pub fn balance(&self, addr: &Address) -> sys::Ret<Option<field::Balance>> {
        self.chain.balance(addr)
    }

    /// V9: contract KV read (active / absent / recoverable).
    pub fn get_contract_kv(
        &self,
        contract: &Address,
        key: &Value,
    ) -> sys::Ret<simcore::sim::simchain::ContractKvRead> {
        self.chain.get_contract_kv(contract, key)
    }

    /// V9: raw settled-disk get.
    pub fn state_get(&self, key: &[u8]) -> sys::Ret<Option<Vec<u8>>> {
        self.chain.state_get(key)
    }
}

/// Execution reverts we can recognize from the error text: the interpreter's
/// `require failed: <value>` (UserAbort), a contract `throw` (`ThrowAbort` whose
/// carrier is stripped below, leaving `VM return failed: <value>`), and thrown
/// user errors. Everything else (signature failure, gas, decode) failed
/// before execution.
fn is_exec_revert(text: &str) -> bool {
    text.starts_with("require failed: ")
        || text.starts_with("VM return failed: ")
        || text.starts_with("throw")
}

fn clamp_u64(v: i64) -> u64 {
    v.max(0) as u64
}

/// Normalize a raw execution error for receipts: strip the `[revert] `,
/// `UserAbort(NNN): ` and `ThrowAbort(NNN): ` carriers so the text is the
/// canonical receipt form (`require failed: <value>` / `VM return failed: <value>`),
/// which the root-side receipt asserts and the assert-line rendering
/// compare against.
pub fn normalize_error_text(text: &str) -> String {
    let mut t = text.trim();
    if let Some(rest) = t.strip_prefix("[revert] ") {
        t = rest.trim();
    }
    // UserAbort(150): require failed: 401u16  →  require failed: 401u16
    // ThrowAbort(151): VM return failed: 42u64  →  VM return failed: 42u64
    //
    // F8.3 verification conclusion: `ActCallError(95): ` is NOT stripped. The corpus'
    // negative tests assert the receipt text exactly (`assert r["error"] ==
    // "ActCallError(95): IntentError(153): …"`) — 30+ cases across
    // core/cpmm/fragment/flashloan. Stripping the carrier is therefore a
    // corpus-wide re-bless, not a report-format tweak; it stays out of scope
    // (see fix-report/WP8b.md).
    for carrier in ["UserAbort(", "ThrowAbort("] {
        if let Some(rest) = t.strip_prefix(carrier)
            && let Some(idx) = rest.find("): ")
        {
            t = &rest[idx + 3..];
        }
    }
    t.to_string()
}

fn convert_receipt(r: &SimReceipt, changes: Vec<ChangeRecord>, debug_logs: bool) -> Receipt {
    // W2: classify revert from ExitObservation when present. Match the
    // historic string law: outermost require/throw/abort/assert (and
    // ExitKind::Revert) count; nested carriers (Fault without those
    // prefixes after normalize) do not. Fall back to normalized text when
    // obs is absent (precheck / Off).
    let error = r.error.as_deref().map(normalize_error_text);
    let reverted = if let Some(obs) = r.exit_obs.as_ref() {
        match obs.kind {
            vm::diag::ExitKind::Revert => true,
            vm::diag::ExitKind::Abort => false,
            vm::diag::ExitKind::Fault => {
                // Outermost trap that would normalize to require/throw text.
                // Nested ActCallError(95) carriers keep Fault + trap but the
                // displayed error still carries the ActCallError prefix —
                // keep those non-revert to preserve lock lines.
                let text = error.as_deref().unwrap_or("");
                is_exec_revert(text)
            }
        }
    } else {
        error.as_deref().map(is_exec_revert).unwrap_or(false)
    };
    Receipt {
        tx_hash: r.tx_hash,
        ok: r.success,
        error,
        reverted,
        gas_compute: clamp_u64(r.gas_buckets.compute),
        gas_resource: clamp_u64(r.gas_buckets.resource),
        gas_storage: clamp_u64(r.gas_buckets.storage),
        logs: decode_logs(&r.logs, debug_logs),
        changes,
        // O3 (spec B4, plan §4.7): carry the structured observation through —
        // failed transactions only (double guard: `SimReceipt` already drops
        // it on success; a success here drops it again).
        exit_obs: if r.success { None } else { r.exit_obs.clone() },
    }
}

fn decode_logs(logs: &[base::LogEntry], debug_logs: bool) -> Vec<LogRecord> {
    let mut out = Vec::new();
    for entry in logs {
        // T7 --debug: complex log values ride the `vm-debug` text carrier
        // (`<addr.readable>\u{1f}<part>\u{1f}..`, see VmLog::debug_text_entry).
        if entry.topic == "vm-debug" {
            let text = String::from_utf8_lossy(&entry.data);
            let mut chunks = text.split('\u{1f}');
            let Some(emitter_text) = chunks.next() else {
                continue;
            };
            let Ok(emitter) = Address::from_readable(emitter_text) else {
                continue;
            };
            out.push(LogRecord {
                emitter,
                parts: chunks.map(|c| c.to_string()).collect(),
            });
            continue;
        }
        if entry.topic != "vm" {
            continue;
        }
        match VmLog::from_bytes(&entry.data) {
            Ok(log) => {
                let mut parts = vec![log_value_text(&log.topic0, debug_logs)];
                for t in [&log.topic1, &log.topic2, &log.topic3] {
                    if !matches!(t, Value::Nil) {
                        parts.push(log_value_text(t, debug_logs));
                    }
                }
                parts.push(log_value_text(&log.data, debug_logs));
                out.push(LogRecord {
                    emitter: log.addr,
                    parts,
                });
            }
            Err(e) => {
                // WP2 F2.12: an undecodable `vm` log entry must not vanish
                // silently — keep the raw bytes visible in the record and
                // warn on stderr so the loss is diagnosable.
                eprintln!(
                    "[simexec] undecodable vm log entry ({} bytes): {e}; raw 0x{}",
                    entry.data.len(),
                    hex::encode(&entry.data)
                );
                out.push(LogRecord {
                    emitter: Address::default(),
                    parts: vec![
                        "undecodable".to_string(),
                        format!("0x{}", hex::encode(&entry.data)),
                    ],
                });
            }
        }
    }
    out
}

/// Display form of a logged value. `debug_logs` (--debug) renders printable
/// ASCII bytes as text — log tags and readable outputs; lock-file rendering
/// keeps the pinned 0x-hex form via [`value_text`].
fn log_value_text(v: &Value, debug_logs: bool) -> String {
    if debug_logs
        && let Value::Bytes(b) = v
        && !b.is_empty()
        && b.iter().all(|c| (0x20..0x7f).contains(c))
    {
        return String::from_utf8_lossy(b).to_string();
    }
    value_text(v)
}

/// Display form of a logged value: integers decimal, bytes 0x-hex, the rest
/// through the JSON form.
pub fn value_text(v: &Value) -> String {
    match v {
        Value::U8(n) => n.to_string(),
        Value::U16(n) => n.to_string(),
        Value::U32(n) => n.to_string(),
        Value::U64(n) => n.to_string(),
        Value::U128(n) => n.to_string(),
        Value::Bytes(b) => format!("0x{}", hex::encode(b)),
        Value::Address(a) => a.to_readable(),
        Value::Nil => "nil".to_string(),
        other => other.to_json(),
    }
}

/// ArgLiteral → vm Value conversion lives in `testrt_front` (the sole
/// consumer); the former unused `literal_to_value` here is gone.
/// Decode a contract-KV stored value: `height(u40) || live_credit(u32) ||
/// recover_credit(u32) || Value::encode()`.
fn stored_value_payload(raw: &[u8]) -> Vec<u8> {
    if raw.len() >= 13 {
        raw[13..].to_vec()
    } else {
        raw.to_vec()
    }
}

fn decode_balance(raw: Option<&[u8]>) -> Option<field::Balance> {
    let raw = raw?;
    let (b, _) = field::Balance::decode(raw).ok()?;
    Some(b)
}

/// Diff two sorted disk snapshots into lock-file change records. Retired
/// from the execution path by BUILD-TEST-PLAN T7 (§10.9) — kept as the
/// reference oracle the writes-path equivalence test compares against
/// (`writes_path_matches_disk_diff`) and for the helper-level unit tests.
pub fn diff_changes(
    before: &[(Vec<u8>, Vec<u8>)],
    after: &[(Vec<u8>, Vec<u8>)],
) -> Vec<ChangeRecord> {
    let bmap: BTreeMap<Vec<u8>, Vec<u8>> = before.iter().cloned().collect();
    let amap: BTreeMap<Vec<u8>, Vec<u8>> = after.iter().cloned().collect();
    let mut out = Vec::new();
    for (key, aval) in &amap {
        let bval = bmap.get(key);
        if bval.map(|b| b == aval).unwrap_or(false) {
            continue;
        }
        classify_change(
            key,
            bval.map(|b| b.as_slice()),
            Some(aval.as_slice()),
            &mut out,
        );
    }
    for (key, bval) in &bmap {
        if !amap.contains_key(key) {
            classify_change(key, Some(bval.as_slice()), None, &mut out);
        }
    }
    out
}

/// BUILD-TEST-PLAN T7 (§10.9): one settled write set (each [`SimWrite`]
/// carrying its replaced `before` value) → ChangeRecords, straight from the
/// receipt — no disk snapshot pair. The records come out in [`diff_changes`]'
/// canonical order, NOT in write order (BTP-T9: the write set's arrival
/// order is an implementation detail — the same batch must always render the
/// same lock lines): net-merge per key (first `before` / last `after`), then
/// present keys key-sorted, deletions key-sorted. A write that lands the
/// value it replaced produces no line (the disk diff never saw it either).
pub fn changes_from_writes(writes: &[SimWrite]) -> Vec<ChangeRecord> {
    let mut net: NetMap = BTreeMap::new();
    for w in writes {
        net.entry(w.key.clone())
            .and_modify(|e| e.1 = w.value.clone())
            .or_insert((w.before.clone(), w.value.clone()));
    }
    emit_net_changes(net)
}

/// BUILD-TEST-PLAN T7 (§10.9): multi-block advance — net-merge the per-block
/// write sets (first `before` / last `after` per key, emitted in sorted key
/// order) so the records equal the retired whole-window disk diff: a
/// 10-block advance renders ONE hac line summing the rewards, not ten
/// intermediate ones (the lock bytes are unchanged).
pub(crate) fn net_changes_of(receipts: &[SimReceipt]) -> Vec<ChangeRecord> {
    let mut net: NetMap = BTreeMap::new();
    for r in receipts {
        for w in &r.writes {
            net.entry(w.key.clone())
                .and_modify(|e| e.1 = w.value.clone())
                .or_insert((w.before.clone(), w.value.clone()));
        }
    }
    emit_net_changes(net)
}

/// Render a net `key → (before, after)` map in [`diff_changes`]' order:
/// entries that exist after the batch (changed or added) in key order, then
/// the keys the batch deleted, also in key order. An unchanged key (equal
/// before/after, including "absent on both sides") produces no line.
fn emit_net_changes(net: NetMap) -> Vec<ChangeRecord> {
    let mut out = Vec::new();
    for present in [true, false] {
        for (key, (before, after)) in &net {
            if after.is_some() != present || before == after {
                continue;
            }
            classify_change(key, before.as_deref(), after.as_deref(), &mut out);
        }
    }
    out
}

fn classify_change(
    key: &[u8],
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    out: &mut Vec<ChangeRecord>,
) {
    let prefix = key.first().copied().unwrap_or(0);
    match prefix {
        0x0b if key.len() == 1 + Address::SIZE => {
            let addr = Address::from(
                key[1..1 + Address::SIZE]
                    .try_into()
                    .unwrap_or([0u8; Address::SIZE]),
            );
            let b = decode_balance(before);
            let a = decode_balance(after);
            let get_hac = |b: &Option<field::Balance>| {
                b.as_ref()
                    .map(|x| x.hacash.clone())
                    .unwrap_or_else(Amount::zero)
            };
            let get_sat = |b: &Option<field::Balance>| {
                b.as_ref()
                    .map(|x| x.satoshi.to_satoshi().uint())
                    .unwrap_or(0)
            };
            let hac_b = get_hac(&b);
            let hac_a = get_hac(&a);
            if hac_b != hac_a {
                out.push(ChangeRecord::Hac {
                    who: addr,
                    from: hac_b,
                    to: hac_a,
                });
            }
            let (sat_b, sat_a) = (get_sat(&b), get_sat(&a));
            if sat_b != sat_a {
                out.push(ChangeRecord::Sat {
                    who: addr,
                    from: sat_b,
                    to: sat_a,
                });
            }
            // Diamond ownership renders through the 0x10 owned-list record
            // (real names) — the balance's diamond count here no longer
            // produces placeholder lines.
            let assets = |b: &Option<field::Balance>| -> Vec<(u64, Amount)> {
                b.as_ref()
                    .map(|x| {
                        x.assets
                            .as_list()
                            .iter()
                            .map(|a| (a.serial.uint(), Amount::zhu(a.amount.uint())))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let (as_b, as_a) = (assets(&b), assets(&a));
            if as_b != as_a {
                for (serial, from, to) in merge_assets(&as_b, &as_a) {
                    out.push(ChangeRecord::Asset {
                        who: addr,
                        serial,
                        from,
                        to,
                    });
                }
            }
        }
        0x10 if key.len() == 1 + Address::SIZE => {
            // Diamond owned-list record: key = 0x10 || address, value =
            // DiamondOwnedForm { names: BytesW4 } — 6-byte names back to
            // back (the lock line carries the real names).
            let addr = Address::from(
                key[1..1 + Address::SIZE]
                    .try_into()
                    .unwrap_or([0u8; Address::SIZE]),
            );
            let names = |raw: Option<&[u8]>| -> Vec<String> {
                raw.and_then(|r| field::DiamondOwnedForm::decode(r).ok())
                    .map(|(f, _)| {
                        f.names
                            .as_ref()
                            .chunks_exact(field::DiamondName::SIZE)
                            .map(|c| String::from_utf8_lossy(c).to_string())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let from = names(before);
            let to = names(after);
            if from != to {
                out.push(ChangeRecord::Hacd {
                    who: addr,
                    from,
                    to,
                });
            }
        }
        0xca if key.len() == 1 + Address::SIZE => {
            // Contract edition record: key = 0xca || address (21 raw bytes);
            // value = ContractEdition { revision u16, raw_size u32, hash 32B }.
            // The lock line renders the revision (the contract version
            // number, PLAN pinned semantics 10).
            let addr = Address::from(
                key[1..1 + Address::SIZE]
                    .try_into()
                    .unwrap_or([0u8; Address::SIZE]),
            );
            let rev = |raw: Option<&[u8]>| -> u64 {
                raw.and_then(|r| vm::contract::ContractEdition::decode(r).ok())
                    .map(|(e, _)| e.revision.uint() as u64)
                    .unwrap_or(0)
            };
            let from = rev(before);
            let to = rev(after);
            if from != to {
                out.push(ChangeRecord::Edition {
                    contract: addr,
                    from,
                    to,
                });
            }
        }
        0xcd if key.len() > 1 => {
            // contract KV: slot = tag 0x00 + addr(21) + key | 0x01 + sha3
            let (contract, key_text) = if key[1] == 0x00 && key.len() >= 2 + Address::SIZE {
                let addr = Address::from(
                    key[2..2 + Address::SIZE]
                        .try_into()
                        .unwrap_or([0u8; Address::SIZE]),
                );
                (addr, key[2 + Address::SIZE..].to_vec())
            } else {
                // hashed slot: no plaintext key
                (Address::default(), key[1..].to_vec())
            };
            let val = |raw: Option<&[u8]>| stored_value_payload(raw.unwrap_or(&[]));
            out.push(ChangeRecord::Storage {
                contract,
                key: key_text,
                from: val(before),
                to: val(after),
            });
        }
        _ => {}
    }
}

fn merge_assets(before: &[(u64, Amount)], after: &[(u64, Amount)]) -> Vec<(u64, Amount, Amount)> {
    let mut out = Vec::new();
    for (serial, amt) in after {
        let old = before
            .iter()
            .find(|(s, _)| s == serial)
            .map(|(_, a)| a.clone())
            .unwrap_or_else(Amount::zero);
        if &old != amt {
            out.push((*serial, old, amt.clone()));
        }
    }
    for (serial, amt) in before {
        if !after.iter().any(|(s, _)| s == serial) {
            out.push((*serial, amt.clone(), Amount::zero()));
        }
    }
    out
}

impl ExecChain for SimExec {
    fn height(&self) -> u64 {
        self.chain.height()
    }

    fn alloc_timestamp(&mut self) -> u64 {
        self.chain.alloc_timestamp()
    }

    fn execute_tx(&mut self, tx: protocol::tx_std::StdTransaction) -> Receipt {
        // BUILD-TEST-PLAN T7 (§10.9): the ChangeRecords come from the
        // receipt's write set (each write carrying its `before` value) —
        // no full-disk snapshot pair, no `disk_entries()` diff.
        let r = self.chain.execute_tx(Arc::new(tx) as base::TxRef);
        convert_receipt(&r, changes_from_writes(&r.writes), self.debug_logs)
    }

    fn advance(
        &mut self,
        by: Option<Address>,
        blocks: u64,
    ) -> Result<(u64, Vec<ChangeRecord>), String> {
        let receipts = self.chain.advance(blocks, by).map_err(|e| e.to_string())?;
        Ok((self.chain.height(), net_changes_of(&receipts)))
    }

    fn set_hac(&mut self, who: &Address, amount: &Amount) -> Result<(), String> {
        self.chain
            .set_balance_hac(who, amount.clone())
            .map_err(|e| e.to_string())
    }

    fn set_sat(&mut self, who: &Address, satoshi: u64) -> Result<(), String> {
        self.chain
            .set_balance_sat(who, satoshi)
            .map_err(|e| e.to_string())
    }

    fn set_asset(&mut self, who: &Address, serial: u64, amount: &Amount) -> Result<(), String> {
        // WP2 F2.2: an unusable amount must fail the setting, not silently
        // write zero atoms — sub-zhu precision refuses via the exact
        // conversion, a value beyond the u64 atom width refuses via try_from.
        let atoms = amount
            .to_zhu_u128_exact()
            .and_then(|zhu| {
                u64::try_from(zhu)
                    .map_err(|_| sys::Error::fault(format!("amount {amount} overflow zhu u64")))
            })
            .map_err(|e| format!("test.set_asset: {e}"))?;
        self.chain
            .set_balance_assets(who, &[(serial, atoms)])
            .map_err(|e| e.to_string())
    }

    fn set_diamonds(&mut self, who: &Address, names: &[String]) -> Result<(), String> {
        let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
        self.chain
            .set_balance_diamonds(who, &refs)
            .map_err(|e| e.to_string())
    }

    fn set_storage(&mut self, contract: &Address, key: &[u8], value: &[u8]) -> Result<(), String> {
        let cadr = ContractAddress::from_addr(*contract).map_err(|e| e.to_string())?;
        self.chain
            .set_contract_kv(
                &cadr,
                Value::Bytes(key.to_vec()),
                Value::Bytes(value.to_vec()),
            )
            .map_err(|e| e.to_string())
    }

    fn load_code(&mut self, addr: &Address, bytes: &[u8]) -> Result<(), String> {
        let cadr = ContractAddress::from_addr(*addr).map_err(|e| e.to_string())?;
        self.chain
            .load_contract_code(&cadr, bytes)
            .map_err(|e| e.to_string())
    }

    fn fork(&self) -> Self {
        SimExec {
            chain: self.chain.fork(),
            debug_logs: self.debug_logs,
        }
    }
}

#[cfg(test)]
mod simexec_tests {
    use super::*;
    use field::Hash;

    #[test]
    fn revert_classification() {
        assert!(is_exec_revert("require failed: 401"));
        assert!(!is_exec_revert("signature verification failed"));
        assert!(!is_exec_revert("gas budget exceeded"));
        // A contract `throw` is an execution revert (ThrowAbort carrier is
        // stripped by normalize_error_text first).
        assert!(is_exec_revert("VM return failed: 42u64"));
    }

    /// W1 probe: prelude k stamps + root-first after fork reset align to
    /// `DEFAULT_BASE_TIMESTAMP` absolute sequence.
    #[test]
    fn w1_timestamp_sequence_prelude_then_root_fork_reset() {
        use crate::plan::DEFAULT_BASE_TIMESTAMP;
        let mut exec = SimExec::from_state_json(None, &Default::default()).unwrap();
        // from_state_json seeds DEFAULT_BASE_TIMESTAMP.
        assert_eq!(exec.chain.next_timestamp(), DEFAULT_BASE_TIMESTAMP);
        let t0 = exec.alloc_timestamp();
        let t1 = exec.alloc_timestamp();
        assert_eq!(
            [t0, t1],
            [DEFAULT_BASE_TIMESTAMP, DEFAULT_BASE_TIMESTAMP + 1]
        );
        // Root fork resets to the pinned base (same absolute start as today).
        let mut fork = exec.fork();
        fork.set_next_timestamp(DEFAULT_BASE_TIMESTAMP);
        let root_first = fork.alloc_timestamp();
        assert_eq!(root_first, DEFAULT_BASE_TIMESTAMP);
    }

    #[test]
    fn normalize_strips_the_throw_carrier() {
        let raw = "[revert] ThrowAbort(151): VM return failed: 42u64";
        assert_eq!(normalize_error_text(raw), "VM return failed: 42u64");
        assert!(is_exec_revert(&normalize_error_text(raw)));
        // The require carrier keeps working.
        assert_eq!(
            normalize_error_text("[revert] UserAbort(150): require failed: 401u16"),
            "require failed: 401u16"
        );
    }

    /// O3 (spec B4): `convert_receipt` carries `SimReceipt.exit_obs` through
    /// to the `Receipt` — failed transactions only; a success drops the
    /// record even when the SimReceipt somehow carries one (double guard).
    #[test]
    fn convert_receipt_carries_exit_obs_on_failures_only() {
        let obs = || vm::diag::ExitObservation {
            kind: vm::diag::ExitKind::Fault,
            code: 150,
            trap: Some(vm::diag::TrapObservation {
                kind: vm::diag::TrapKind::Require,
                code: 150,
                value: Some(Value::U16(404)),
                depth: 0,
                contract: None,
                code_id: [9u8; 32],
                pc: 12,
            }),
            returned: None,
            gas: None,
            chain: Vec::new(),
        };
        let sim = |success: bool, obs: Option<vm::diag::ExitObservation>| SimReceipt {
            tx_hash: Hash::default(),
            height: 1,
            timestamp: 0,
            success,
            error: (!success).then(|| "require failed: 404u16".to_string()),
            logs: Vec::new(),
            writes: Vec::new(),
            gas_buckets: Default::default(),
            exit_obs: obs,
        };
        // Failed + observed → carried.
        let r = convert_receipt(&sim(false, Some(obs())), Vec::new(), false);
        assert!(!r.ok);
        assert_eq!(r.error.as_deref(), Some("require failed: 404u16"));
        let carried = r.exit_obs.expect("failed receipt must carry the record");
        assert_eq!(carried.code, 150);
        assert_eq!(
            carried.trap.as_ref().and_then(|t| t.value.clone()),
            Some(Value::U16(404))
        );
        // Failed but unobserved (precheck / Off level) → None.
        let r = convert_receipt(&sim(false, None), Vec::new(), false);
        assert!(r.exit_obs.is_none());
        // Success drops the record (§4.6 adoption: success never carries).
        let r = convert_receipt(&sim(true, Some(obs())), Vec::new(), false);
        assert!(r.ok);
        assert!(
            r.exit_obs.is_none(),
            "a successful receipt drops the record"
        );
    }

    #[test]
    fn edition_changes_are_recorded() {
        use field::Encode as _;
        use vm::contract::ContractEdition;
        let addr = Address::from({
            let mut b = [0u8; Address::SIZE];
            b[0] = Address::VERSION_CONTRACT;
            b
        });
        let mut key = vec![0xca];
        key.extend_from_slice(addr.as_bytes());
        let ed = |rev: u16| {
            ContractEdition {
                revision: field::Uint2::from(rev),
                raw_size: field::Uint4::from(1568u32),
                hash: Hash::default(),
            }
            .encode()
        };
        let before = vec![(key.clone(), ed(0))];
        let after = vec![(key.clone(), ed(3))];
        let changes = diff_changes(&before, &after);
        match changes.as_slice() {
            [ChangeRecord::Edition { contract, from, to }] => {
                assert_eq!(*contract, addr);
                assert_eq!((*from, *to), (0, 3));
            }
            other => panic!("expected one edition change, got {other:?}"),
        }
        // Same revision → no line.
        let same = diff_changes(&before, &vec![(key, ed(0))]);
        assert!(same.is_empty(), "{same:?}");
    }

    #[test]
    fn value_text_forms() {
        assert_eq!(value_text(&Value::U64(7)), "7");
        assert_eq!(value_text(&Value::nil()), "nil");
    }

    #[test]
    fn hacd_changes_carry_real_names() {
        use field::Encode as _;
        let addr = Address::from([7u8; Address::SIZE]);
        let owned = |names: &[&str]| {
            field::DiamondOwnedForm {
                names: field::BytesW4::from(
                    names
                        .iter()
                        .map(|n| n.as_bytes().to_vec())
                        .collect::<Vec<Vec<u8>>>()
                        .concat(),
                )
                .unwrap_or_default(),
            }
            .encode()
        };
        let mut key = vec![0x10];
        key.extend_from_slice(addr.as_bytes());
        let before = vec![(key.clone(), owned(&["WTYUIA"]))];
        let after = vec![(key.clone(), owned(&["WTYUIA", "MEKBSZ"]))];
        let changes = diff_changes(&before, &after);
        match changes.as_slice() {
            [ChangeRecord::Hacd { who, from, to }] => {
                assert_eq!(*who, addr);
                assert_eq!(from, &["WTYUIA".to_string()]);
                assert_eq!(to, &["WTYUIA".to_string(), "MEKBSZ".to_string()]);
            }
            other => panic!("expected one hacd change, got {other:?}"),
        }
        // Balance-count changes alone no longer emit placeholder lines.
        let mut bal = field::Balance::default();
        bal.hacash = Amount::mei(1);
        let mut bkey = vec![0x0b];
        bkey.extend_from_slice(addr.as_bytes());
        let before = vec![(bkey.clone(), bal.encode())];
        bal.diamond = field::DiamondNumberAuto::from_diamond(&field::Uint3::from(3u32));
        let after = vec![(bkey.clone(), bal.encode())];
        let changes = diff_changes(&before, &after);
        assert!(
            changes
                .iter()
                .all(|c| !matches!(c, ChangeRecord::Hacd { .. })),
            "no hacd line from the count alone: {changes:?}"
        );
    }

    #[test]
    fn balance_change_diffing() {
        // Build two disk snapshots differing in one balance key.
        let addr = Address::from([0u8; Address::SIZE]);
        let mut bal = field::Balance::default();
        bal.hacash = Amount::mei(5);
        let mut key = vec![0x0b];
        key.extend_from_slice(addr.as_bytes());
        let before = vec![(key.clone(), field::Encode::encode(&bal))];
        bal.hacash = Amount::mei(4);
        let after = vec![(key, field::Encode::encode(&bal))];
        let changes = diff_changes(&before, &after);
        assert_eq!(changes.len(), 1);
        match &changes[0] {
            ChangeRecord::Hac { who, from, to } => {
                assert_eq!(*who, addr);
                assert_eq!(from.to_mei_u64().unwrap(), 5);
                assert_eq!(to.to_mei_u64().unwrap(), 4);
            }
            other => panic!("expected hac change, got {other:?}"),
        }
    }

    // ---------------------------------------- WP2 F2.1 / F2.2 (test.set_asset)

    fn holder(seed: u8) -> Address {
        let mut bytes = [0u8; Address::SIZE];
        bytes[0] = Address::VERSION_PRIVAKEY;
        bytes[1] = seed;
        Address::from(bytes)
    }

    fn empty_exec() -> SimExec {
        SimExec::from_state_json(None, &std::collections::HashMap::new()).unwrap()
    }

    /// F2.1 through the ExecChain hook: a second `set_asset` on one address
    /// must keep the first serial (the cpmm double-reserve prelude law).
    #[test]
    fn set_asset_upserts_per_serial_through_exec_chain() {
        let mut ex = empty_exec();
        let who = holder(0x31);
        ex.set_asset(&who, 11, &Amount::from("10:248").unwrap())
            .unwrap();
        ex.set_asset(&who, 12, &Amount::from("20:248").unwrap())
            .unwrap();
        let bal = ex.chain.balance(&who).unwrap().unwrap_or_default();
        let atoms = |serial: u64| {
            bal.asset(field::Fold64::from(serial).unwrap())
                .map(|a| a.amount.uint())
        };
        assert_eq!(atoms(11), Some(1_000_000_000), "serial 11 must survive");
        assert_eq!(atoms(12), Some(2_000_000_000));
    }

    /// WP2 F2.12: an undecodable `vm` log entry survives as a record
    /// carrying the raw hex (with a stderr warning) instead of vanishing
    /// silently.
    #[test]
    fn undecodable_vm_log_keeps_raw_hex() {
        let entry = base::LogEntry {
            topic: "vm".to_string(),
            data: vec![0xde, 0xad],
        };
        let records = decode_logs(&[entry], false);
        assert_eq!(records.len(), 1, "the undecodable entry must not vanish");
        assert_eq!(records[0].parts, vec!["undecodable", "0xdead"]);
    }

    /// F2.2: a sub-zhu amount and an over-u64 amount must fail the setting
    /// with a readable error and write nothing (the old code silently wrote
    /// 0 atoms for both).
    #[test]
    fn set_asset_amount_failures_propagate() {
        let mut ex = empty_exec();
        let who = holder(0x32);

        // 1:239 = 0.1 zhu — sub-zhu precision (the old code silently wrote
        // the truncated 0 atoms).
        let err = ex
            .set_asset(&who, 11, &Amount::from("1:239").unwrap())
            .unwrap_err();
        assert!(
            err.contains("precision below unit"),
            "sub-zhu amount must be refused, got: {err}"
        );

        // 2^64 zhu-scale atoms overflow the u64 storage width.
        let wide = Amount::from("18446744073709551616:244").unwrap();
        let err = ex.set_asset(&who, 12, &wide).unwrap_err();
        assert!(
            err.contains("overflow zhu u64"),
            "over-wide amount must be refused, got: {err}"
        );

        // Nothing may have been written by the failed settings.
        let bal = ex.chain.balance(&who).unwrap().unwrap_or_default();
        assert!(
            bal.assets.0.is_empty(),
            "failed settings must not write, got {bal:?}"
        );

        // Integral amounts still land.
        ex.set_asset(&who, 11, &Amount::from("1:248").unwrap())
            .unwrap();
        let bal = ex.chain.balance(&who).unwrap().unwrap_or_default();
        assert_eq!(
            bal.asset(field::Fold64::from(11).unwrap())
                .map(|a| a.amount.uint()),
            Some(100_000_000)
        );
    }

    // ------------------------ BUILD-TEST-PLAN T7 (§10.9): writes-path equivalence

    /// `ChangeRecord` carries no `PartialEq` (runner.rs is outside this
    /// task's files), so equivalence compares canonical rendered forms.
    fn change_sig(cs: &[ChangeRecord]) -> Vec<String> {
        cs.iter()
            .map(|c| match c {
                ChangeRecord::Hac { who, from, to } => format!(
                    "hac {} {} -> {}",
                    who.to_readable(),
                    crate::runner::render_amount(from),
                    crate::runner::render_amount(to)
                ),
                ChangeRecord::Sat { who, from, to } => {
                    format!("sat {} {} -> {}", who.to_readable(), from, to)
                }
                ChangeRecord::Asset {
                    who,
                    serial,
                    from,
                    to,
                } => format!(
                    "asset {} {} {} -> {}",
                    who.to_readable(),
                    serial,
                    crate::runner::render_amount(from),
                    crate::runner::render_amount(to)
                ),
                ChangeRecord::Hacd { who, from, to } => {
                    format!("hacd {} {:?} -> {:?}", who.to_readable(), from, to)
                }
                ChangeRecord::Edition { contract, from, to } => {
                    format!("edition {} {} -> {}", contract.to_readable(), from, to)
                }
                ChangeRecord::Storage {
                    contract,
                    key,
                    from,
                    to,
                } => format!(
                    "storage {} {} {} -> {}",
                    contract.to_readable(),
                    crate::runner::render_key(key),
                    crate::runner::render_value(from),
                    crate::runner::render_value(to)
                ),
            })
            .collect()
    }

    /// The storage contract of `testkit-tests/tests/simchain_core.rs` (proven to
    /// compile and to SNEW key 0x01 with 1000 rent periods).
    fn t7_contract() -> String {
        r#"
pragma fitsh 1.0.0
contract SimStore {
    function load_u64(key: bytes) -> u64 {
        var v = storage_load(key)
        if v is nil { return 0 }
        return v
    }
    function save_u64(key: bytes, val: u64) {
        var st = storage_stat(key)
        if st is nil {
            storage_new(key, val, 1000)
        } else {
            storage_edit(key, val)
        }
    }
    function external entry(n: u64) -> u64 {
        var old = self.load_u64(0x01)
        self.save_u64(0x01, old + n)
        return old
    }
}
"#
        .to_string()
    }

    fn t7_sto() -> vm::contract::ContractSto {
        let (contract, _, _) =
            vm::fitshc::compiler::compile(&t7_contract()).expect("sim contract compiles");
        contract.into_sto()
    }

    fn t7_deploy(
        chain: &mut SimChain,
        by: &sys::Account,
    ) -> (vm::ContractAddress, simcore::sim::simchain::SimReceipt) {
        let services = chain.services();
        let params = services.vm_params().unwrap().clone();
        let sto = t7_sto();
        let main = Address::from(*by.address());
        let nonce = chain.take_deploy_nonce(&main);
        let caddr = SimChain::contract_address(&main, nonce);
        let mut ctx = simcore::sim::context::TestContext::new(
            services.clone(),
            Arc::new(simcore::sim::tx::DummyTx),
        );
        base::init_block_contract_storage_budget(&mut ctx.layer, &params, 1).unwrap();
        let mut act = vm::action::ContractDeploy::new();
        act.nonce = field::Uint4::from(nonce);
        act.protocol_cost = vm::action::contract_protocol_cost_min(
            &ctx,
            vm::action::contract_deploy_charge_bytes(&sto),
            10_000,
        )
        .unwrap();
        act.contract = sto;
        let mut tx = protocol::tx_std::StdTransaction::new_by(
            hacash_params::TX_TYPE_3,
            main,
            Amount::from("1:244").unwrap(),
            0,
        );
        tx.gas_max = field::Uint1::from(99u8);
        tx.push_action_in(Arc::new(act));
        let receipt = chain.execute_signed(tx, by, &[]).expect_success().clone();
        (caddr, receipt)
    }

    /// Main-call tx for `entry(n)`; `fail` targets a function that does not
    /// exist, so the transaction reverts (its writes must come back
    /// discarded — an empty change set on both paths).
    fn t7_call_tx(
        by: &sys::Account,
        caddr: vm::ContractAddress,
        n: u64,
        fail: bool,
    ) -> protocol::tx_std::StdTransaction {
        let fname = if fail { "no_such_fn" } else { "entry" };
        let mut codes = vm::build_call_codes(fname, &[Value::U64(n)]).unwrap();
        codes.pop(); // drop the trailing RET (same shape as simchain_core)
        codes.push(vm::Bytecode::PNIL as u8);
        codes.push(vm::Bytecode::RET as u8);
        let act = vm::action::ContractMainCall::from_bytecode(codes).unwrap();
        let main = Address::from(*by.address());
        let mut tx = protocol::tx_std::StdTransaction::new_by(
            hacash_params::TX_TYPE_3,
            main,
            Amount::from("1:244").unwrap(),
            0,
        );
        tx.gas_max = field::Uint1::from(99u8);
        tx.addrlist = field::AddrOrList::from_list(vec![main, caddr.to_addr()]).unwrap();
        tx.push_action_in(Arc::new(act));
        tx
    }

    /// §10.9 acceptance: over the same batch of transactions (deploy, call,
    /// reverted call, 3-block advance) the writes path produces EXACTLY the
    /// ChangeRecords the retired full-disk diff produced — per transaction
    /// and net over the advance window.
    #[test]
    fn writes_path_matches_disk_diff() {
        let mut chain = SimChain::new().unwrap();
        chain.register_account("alice", "t7-alice-pass").unwrap();
        let alice = chain.account("alice").unwrap().clone();
        // Fund the deployer (protocol cost + fee + gas need real balance).
        let alice_addr = Address::from(*alice.address());
        chain
            .set_balance_hac(&alice_addr, Amount::mei(1_000_000))
            .unwrap();

        // Deploy: fees move balances, the contract edition and its KV land.
        let before = chain.disk_entries();
        let (caddr, deploy_receipt) = t7_deploy(&mut chain, &alice);
        let after = chain.disk_entries();
        assert_eq!(
            change_sig(&changes_from_writes(&deploy_receipt.writes)),
            change_sig(&diff_changes(&before, &after)),
            "deploy tx: writes path must equal the disk diff"
        );
        // BTP-T9: the same receipt's write set in reverse arrival order
        // renders the identical lock lines.
        let mut deploy_rev = deploy_receipt.writes.clone();
        deploy_rev.reverse();
        assert_eq!(
            change_sig(&changes_from_writes(&deploy_rev)),
            change_sig(&changes_from_writes(&deploy_receipt.writes)),
            "deploy tx: write arrival order must not change the records"
        );

        // Successful call: storage write + fee flows.
        let before = chain.disk_entries();
        let ok = chain.execute_signed(t7_call_tx(&alice, caddr, 7, false), &alice, &[]);
        ok.expect_success();
        let after = chain.disk_entries();
        assert_eq!(
            change_sig(&changes_from_writes(&ok.writes)),
            change_sig(&diff_changes(&before, &after)),
            "call tx: writes path must equal the disk diff"
        );
        assert!(
            ok.writes.iter().any(|w| w.key.first() == Some(&0xcd)),
            "the fixture must include a contract-KV write"
        );

        // Reverted call: writes discarded on both paths (empty change set).
        let before = chain.disk_entries();
        let bad = chain.execute_signed(t7_call_tx(&alice, caddr, 7, true), &alice, &[]);
        assert!(!bad.success, "the nonexistent-function call must revert");
        let after = chain.disk_entries();
        assert_eq!(before, after, "a reverted tx settles nothing");
        assert!(bad.writes.is_empty());
        assert!(changes_from_writes(&bad.writes).is_empty());

        // Multi-block advance (blocks paid to the funded deployer — the
        // default author is the burn address, whose balance write is an
        // equal-value write and rightly produces nothing): the NET of the
        // per-block write sets (first before / last after per key) equals
        // the whole-window disk diff — ONE hac reward line, not three.
        let before = chain.disk_entries();
        let receipts = chain.advance(3, Some(alice_addr)).unwrap();
        let after = chain.disk_entries();
        assert_eq!(receipts.len(), 3);
        let net = net_changes_of(&receipts);
        assert_eq!(
            change_sig(&net),
            change_sig(&diff_changes(&before, &after)),
            "advance: net writes path must equal the whole-window disk diff"
        );
        let hac_lines = net
            .iter()
            .filter(|c| matches!(c, ChangeRecord::Hac { .. }))
            .count();
        assert_eq!(
            hac_lines, 1,
            "the 3-block reward must net to ONE hac line: {net:?}"
        );
        // NOTE (BTP-T9): block CHRONOLOGY is semantic (first `before` / last
        // `after` define the window), so only the arrival order WITHIN one
        // settled write set is free — see `changes_from_writes_is_order_
        // independent`.
    }

    /// BTP-T9 (§10.9 literally: "same ChangeRecord"): the write set's ARRIVAL
    /// order is an implementation detail. The same batch handed over in any
    /// order renders the same records, in `diff_changes` order — present keys
    /// by key (byte order), deletions last by key. This is the regression the
    /// corpus saw as two `hacd`/`hac` lines swapping when T7 replaced the
    /// full-disk diff with the receipt's write set.
    #[test]
    fn changes_from_writes_is_order_independent() {
        use field::Encode as _;
        let addr_a = Address::from([7u8; Address::SIZE]);
        let addr_b = Address::from([8u8; Address::SIZE]);
        let bal_key = |addr: &Address| {
            let mut k = vec![0x0b];
            k.extend_from_slice(addr.as_bytes());
            k
        };
        let bal = |mei: u64| {
            let mut b = field::Balance::default();
            b.hacash = Amount::mei(mei);
            b.encode()
        };
        let (ka, kb) = (bal_key(&addr_a), bal_key(&addr_b));
        let mut kv_del = vec![0xcd, 0x00];
        kv_del.extend_from_slice(addr_a.as_bytes());
        kv_del.push(0x09);

        // b (0x0b..08) sorts after a (0x0b..07); the fixture lists them in
        // the OPPOSITE order on purpose.
        let writes = vec![
            SimWrite {
                key: kb.clone(),
                before: Some(bal(5)),
                value: Some(bal(6)),
            },
            SimWrite {
                key: kv_del.clone(),
                before: Some(b"gone".to_vec()),
                value: None,
            },
            SimWrite {
                key: ka.clone(),
                before: Some(bal(9)),
                value: Some(bal(8)),
            },
        ];
        // The equivalent whole-disk snapshot pair (sorted, the disk_entries
        // law): the write set must render EXACTLY the retired diff — same
        // records, same order.
        let mut before = vec![
            (ka.clone(), bal(9)),
            (kb.clone(), bal(5)),
            (kv_del.clone(), b"gone".to_vec()),
        ];
        let mut after = vec![(ka.clone(), bal(8)), (kb.clone(), bal(6))];
        before.sort();
        after.sort();
        let want = diff_changes(&before, &after);
        assert!(
            matches!(
                want.as_slice(),
                [
                    ChangeRecord::Hac { .. },
                    ChangeRecord::Hac { .. },
                    ChangeRecord::Storage { .. }
                ]
            ),
            "this fixture must produce two hac lines (key order) then the deletion: {want:?}"
        );
        assert_eq!(
            change_sig(&changes_from_writes(&writes)),
            change_sig(&want),
            "the writes path must equal the full-disk diff, order included"
        );
        // Every arrival order renders the identical sequence.
        let mut rev = writes.clone();
        rev.reverse();
        let mut rot = writes.clone();
        rot.rotate_left(1);
        let sorted = {
            let mut s = writes.clone();
            s.sort_by(|x, y| x.key.cmp(&y.key));
            s
        };
        for variant in [&rev, &rot, &sorted] {
            assert_eq!(
                change_sig(&changes_from_writes(variant)),
                change_sig(&want),
                "arrival order must not change the records"
            );
        }
    }

    /// The synthetic corner of the same law: equal-value writes produce no
    /// line, deletions render on both paths, ignored namespaces (0x0a)
    /// behave identically.
    #[test]
    fn writes_path_matches_disk_diff_synthetic() {
        use field::Encode as _;
        let addr = Address::from([4u8; Address::SIZE]);
        let mut bal = field::Balance::default();
        bal.hacash = Amount::mei(5);
        let mut bal_key = vec![0x0b];
        bal_key.extend_from_slice(addr.as_bytes());
        let enc5 = bal.encode();
        bal.hacash = Amount::mei(4);
        let enc4 = bal.encode();

        let mut sto_a = vec![0xcd, 0x00];
        sto_a.extend_from_slice(addr.as_bytes());
        sto_a.push(0x01);
        let mut sto_b = vec![0xcd, 0x00];
        sto_b.extend_from_slice(addr.as_bytes());
        sto_b.push(0x02);
        let mut tx_exist = vec![0x0a];
        tx_exist.extend_from_slice(&[9u8; 32]);

        // before disk: bal=5, sto_a=v1, sto_b=old
        let before = vec![
            (bal_key.clone(), enc5.clone()),
            (sto_a.clone(), b"v1".to_vec()),
            (sto_b.clone(), b"old".to_vec()),
        ];
        // after disk: bal=4, sto_a=v1 (REWRITTEN SAME BYTES), sto_b deleted,
        // a new KV, the tx-exist namespace entry.
        let after = vec![
            (bal_key.clone(), enc4.clone()),
            (sto_a.clone(), b"v1".to_vec()),
            (tx_exist.clone(), b"x".to_vec()),
            (sto_b.clone(), b"new".to_vec()),
        ];
        // Snapshots are sorted (disk_entries law); the fixture lists keys
        // unordered, so sort explicitly.
        let mut before = before;
        let mut after = after;
        before.sort();
        after.sort();

        let mut writes = vec![
            SimWrite {
                key: bal_key.clone(),
                before: Some(enc5.clone()),
                value: Some(enc4.clone()),
            },
            SimWrite {
                key: sto_a.clone(),
                before: Some(b"v1".to_vec()),
                value: Some(b"v1".to_vec()),
            },
            SimWrite {
                key: tx_exist.clone(),
                before: None,
                value: Some(b"x".to_vec()),
            },
            SimWrite {
                key: sto_b.clone(),
                before: Some(b"old".to_vec()),
                value: Some(b"new".to_vec()),
            },
        ];
        // The chain guarantees a key-sorted write set (collect_writes); the
        // synthetic fixture honors the same invariant.
        writes.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(
            change_sig(&changes_from_writes(&writes)),
            change_sig(&diff_changes(&before, &after)),
            "synthetic batch: both paths agree"
        );
        // And the deletion corner alone: removing a KV renders on both.
        let del_writes = vec![SimWrite {
            key: sto_b.clone(),
            before: Some(b"old".to_vec()),
            value: None,
        }];
        let del_before = vec![(sto_b.clone(), b"old".to_vec())];
        let del_after: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        assert_eq!(
            change_sig(&changes_from_writes(&del_writes)),
            change_sig(&diff_changes(&del_before, &del_after))
        );
        assert!(matches!(
            changes_from_writes(&del_writes).as_slice(),
            [ChangeRecord::Storage { .. }]
        ));
    }
}

#[cfg(test)]
mod w1_sequence_tests {
    use super::*;

    /// W1 sibling of the probe in `simexec_tests`: within ONE root fork the
    /// counter keeps climbing (prelude stamps flow into the root's txs with
    /// no repeat), and every fresh fork resets to the pinned base (roots
    /// stay independent of the prelude's stamp count).
    #[test]
    fn w1_sequence_continues_within_a_fork_and_resets_per_fork() {
        use crate::plan::DEFAULT_BASE_TIMESTAMP;
        let mut exec = SimExec::from_state_json(None, &Default::default()).unwrap();
        let mut fork = exec.fork();
        fork.set_next_timestamp(DEFAULT_BASE_TIMESTAMP);
        let stamps: Vec<u64> = (0..4).map(|_| fork.alloc_timestamp()).collect();
        assert_eq!(
            stamps,
            vec![
                DEFAULT_BASE_TIMESTAMP,
                DEFAULT_BASE_TIMESTAMP + 1,
                DEFAULT_BASE_TIMESTAMP + 2,
                DEFAULT_BASE_TIMESTAMP + 3,
            ],
            "allocs within one fork climb with no repeat"
        );
        // A fresh fork (the next root) re-anchors at the base regardless of
        // how many stamps the previous root consumed.
        let mut fork2 = exec.fork();
        fork2.set_next_timestamp(DEFAULT_BASE_TIMESTAMP);
        assert_eq!(
            fork2.alloc_timestamp(),
            DEFAULT_BASE_TIMESTAMP,
            "each root fork restarts the sequence at the pinned base"
        );
    }
}
