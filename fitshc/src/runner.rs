//! Shared runner primitives for the fitshc test/call surfaces.
//!
//! The old step-DSL test execution retired with FIX WP1; the new track
//! (`testrt.rs`) drives `SimExec` directly. BTP T6 removed the old call/gas
//! prelude builder (`build_prelude` / `execute_deploy` / `apply_*` /
//! `TestCtx` / `RunNames` / `resolve_deploy_path` / the receipt-matcher pair)
//! — `call`/`gas` now share the test frontend's planner and executor
//! (`testrt_front::prepare_call_prelude` / `execute_prelude`). What
//! survives here:
//!
//! - the shared data vocabulary — [`Receipt`] / [`ChangeRecord`] /
//!   [`LogRecord`] — and the [`ExecChain`] execution seam (implemented by
//!   `simexec::SimExec` on top of `simcore`'s SimChain);
//! - lock/report rendering helpers shared with the new test backend
//!   ([`render_amount`] / [`render_key`] / [`render_value`] /
//!   [`render_receipt_error`] / [`print_receipt_logs`] / [`name_or_addr`]);
//! - [`TestOutcome`], the per-run report shape the new track fills.
//!
//! Pin kept from the retired runner (honored by the shared executor): a
//! `.code` deploy consumes the deployer's nonce slot (address =
//!   `ContractAddress::calculate(deployer, nonce)`) but sends no transaction
//!   and runs no Construct — otherwise two consecutive `.code` loads would
//!   collide on one address.

use std::collections::BTreeMap;

use field::{Address, Amount, Hash};
use vm::Value;

use crate::lockfile::LockEntry;
use crate::txbuild::Names;

/// One log record from a transaction: emitter contract + values.
#[derive(Debug, Clone)]
pub struct LogRecord {
    pub emitter: Address,
    pub parts: Vec<String>,
}

/// One state change from a transaction's write set.
#[derive(Debug, Clone)]
pub enum ChangeRecord {
    Hac {
        who: Address,
        from: Amount,
        to: Amount,
    },
    Sat {
        who: Address,
        from: u64,
        to: u64,
    },
    Hacd {
        who: Address,
        from: Vec<String>,
        to: Vec<String>,
    },
    Asset {
        who: Address,
        serial: u64,
        from: Amount,
        to: Amount,
    },
    Storage {
        contract: Address,
        key: Vec<u8>,
        from: Vec<u8>,
        to: Vec<u8>,
    },
    Edition {
        contract: Address,
        from: u64,
        to: u64,
    },
}

/// Receipt of one executed transaction.
#[derive(Debug, Clone)]
pub struct Receipt {
    pub tx_hash: Hash,
    pub ok: bool,
    /// Full error text (revert message or pre-check failure), `None` on ok.
    pub error: Option<String>,
    /// True when the failure came from execution (a revert), not a
    /// pre-check (bad signature, insufficient fee/gas...).
    pub reverted: bool,
    pub gas_compute: u64,
    pub gas_resource: u64,
    pub gas_storage: u64,
    pub logs: Vec<LogRecord>,
    pub changes: Vec<ChangeRecord>,
    /// O3 (plan §4.7, orchestration contract §1.4): the structured exit
    /// observation of the failed entry, carried through from `SimReceipt` —
    /// present only when the transaction FAILED and its VM ran at a non-Off
    /// diagnostic level; a successful receipt never carries one (even if a
    /// swallowed revert left a record in the VM slot). Debug/Clone only:
    /// lock lines and `r[0..6]` are untouched (plan §8: structured fields
    /// stay out of lock comparison; spec §2.3 `git grep exit_obs
    /// fitshc/src/lockfile.rs` stays empty). FnTrace-fs: the field DOES have
    /// a rendering path now — failure REPORTS only (`RootReport.failure`,
    /// the `[testrt] reverted:` note, `fitshc call` errors); the lock face
    /// stays untouched (the call path never enters `LockEntry::lines`).
    pub exit_obs: Option<vm::diag::ExitObservation>,
}

/// The execution backend the prelude builder and the new test backend
/// drive. Implemented by the SimChain adapter (`simexec::SimExec`) —
/// everything here is what the caller needs from it.
pub trait ExecChain {
    /// Current block height.
    fn height(&self) -> u64;
    /// W1: allocate the next transaction timestamp from the chain counter.
    fn alloc_timestamp(&mut self) -> u64;
    /// Execute one signed transaction in a fresh block (height +1 per tx);
    /// on failure the block's writes are discarded and the receipt carries
    /// the error text.
    fn execute_tx(&mut self, tx: protocol::tx_std::StdTransaction) -> Receipt;
    /// Push N empty blocks; `by` is the coinbase receiver (None = the
    /// state.json author). Returns the new height plus the block writes
    /// (coinbase rewards) as lock-file changes.
    fn advance(
        &mut self,
        by: Option<Address>,
        blocks: u64,
    ) -> Result<(u64, Vec<ChangeRecord>), String>;
    /// Direct ledger/KV writes (environment settings; no gas, no receipt).
    fn set_hac(&mut self, who: &Address, amount: &Amount) -> Result<(), String>;
    fn set_sat(&mut self, who: &Address, satoshi: u64) -> Result<(), String>;
    fn set_asset(&mut self, who: &Address, serial: u64, amount: &Amount) -> Result<(), String>;
    fn set_diamonds(&mut self, who: &Address, names: &[String]) -> Result<(), String>;
    /// Write one contract KV entry with credit filled (BTP T6: the prelude
    /// `storage` statement carries raw bytes — the same shapes the chain's
    /// own key law derives).
    fn set_storage(&mut self, contract: &Address, key: &[u8], value: &[u8]) -> Result<(), String>;
    /// Load a `.code` file's bytes as a live contract at `addr` (no
    /// transaction, no Construct; edition via `calc_edition`).
    fn load_code(&mut self, addr: &Address, bytes: &[u8]) -> Result<(), String>;
    /// Deep-copy the whole simulation state (per-run fork).
    fn fork(&self) -> Self
    where
        Self: Sized;
}

/// A single run's outcome (one report/lock batch worth).  BUILD-TEST-PLAN
/// T1: `skipped_debug_only` is gone — it was permanently `false` (every
/// debug-only root runs; nothing ever skipped), so the field carried no
/// information and only polluted the report shape.
pub struct TestOutcome {
    pub id: String,
    pub ok: bool,
    pub failure: Option<String>,
    pub entries: Vec<LockEntry>,
}

/// TESTRT WP-H: reverse name lookup shared with the new test backend.
pub fn name_or_addr(addr: &Address, names: &Names) -> String {
    // Reverse-lookup through the shared table: accounts and contracts.
    for (name, candidate) in names.contracts.iter() {
        if candidate == addr {
            return name.clone();
        }
    }
    for (name, acc) in names.accounts.iter() {
        if Address::from(*acc.address()) == *addr {
            return name.clone();
        }
    }
    addr.to_readable()
}

#[cfg(test)]
mod runner_tests {
    use super::*;

    #[test]
    fn fragment_assert_reports_fragment_file_and_line() {
        let lines = BTreeMap::from([(
            // Merge-unique shifted key (F2.8 base 1_000_000 + fragment line
            // 2 - 1); the report carries the fragment's own line 2.
            1_000_001u32,
            AssertSite {
                text: "assert x > 100".to_string(),
                file: Some("inc_frag.fitsh".to_string()),
                line: 2,
            },
        )]);
        let err = render_receipt_error("require failed: 1000001u32", &lines, "entry.test.fitsh");
        assert_eq!(err, "inc_frag.fitsh:2: assert failed: assert x > 100");
    }

    fn assert_lines_37() -> BTreeMap<u32, AssertSite> {
        BTreeMap::from([(
            37u32,
            AssertSite {
                text: "assert x == 1".to_string(),
                file: None,
                line: 37,
            },
        )])
    }

    /// End-to-end over the rewriter: the emitted require value for a line-1
    /// assert is the line itself in its natural width (F2.4 reverted — see
    /// the BLOCKED-DEFERRED note), and non-assert receipts (any failure
    /// text) are untouched by the renderer.
    #[test]
    fn rewrite_emits_the_line_as_the_require_value() {
        use vm::KwTy;
        use vm::Token;
        use vm::lang::Tokenizer;
        let src = "assert x == 1\n"; // line 1
        let (tokens, spans) = Tokenizer::new(src.as_bytes()).parse_with_spans().unwrap();
        let (out, _) = vm::fitshc::call_body::rewrite_asserts(&tokens, &spans).unwrap();
        // Rewriter output: require <1>, x == 1 ..
        assert!(matches!(out[0], Token::Keyword(KwTy::Require)));
        assert_eq!(out[1], Token::Integer(1));
        // Renderer leaves non-require failure texts untouched.
        assert_eq!(
            render_receipt_error("bad signature", &assert_lines_37(), "t.fitsh"),
            "bad signature"
        );
    }
}

// ---------------------------------------------------------------------------
// Lock-entry rendering helpers (shared formatting pins)
/// Join log value texts with single spaces (lock-line form without the
/// emitter prefix).
pub fn log_record_parts(parts: &[String]) -> String {
    parts.join(" ")
}

/// One assert site in the failure-attribution table (WP2 F2.8).
#[derive(Debug, Clone)]
pub struct AssertSite {
    /// The assert's original source text (trimmed line).
    pub text: String,
    /// Source file label for the report. `None` = the entry file (the
    /// root's own `file` label stays in use); `Some` = an include
    /// fragment's path.
    pub file: Option<String>,
    /// The line to REPORT. For entry-file asserts this is the key itself
    /// (the file-global line); for include fragments it is the fragment's
    /// own real line (the key is the fragment's shifted, merge-unique
    /// line).
    pub line: u32,
}

impl AssertSite {
    fn render(&self, entry_file: &str) -> String {
        let label = self.file.as_deref().unwrap_or(entry_file);
        format!("{label}:{}: assert failed: {}", self.line, self.text)
    }
}

/// Rewrite a receipt error: `require failed: <line>` where the line is one
/// of this call body's asserts becomes `file:line: assert failed: <original text>`.
/// Contract-origin requires whose number matches no assert line pass through
/// unchanged.
///
/// WP2 F2.4 NOTE (BLOCKED-DEFERRED): the namespace split that kept a
/// business `require <n>` from colliding with an assert at line n was
/// reverted (the offset changed the packed value width → payload bytes →
/// gas → corpus lock drift; FIX-PLAN §6.3). The single-namespace mapping is
/// restored: a business require whose value equals an assert line is still
/// misattributed (known behavior, pre-existing).
pub fn render_receipt_error(
    err: &str,
    assert_lines: &BTreeMap<u32, AssertSite>,
    file: &str,
) -> String {
    render_receipt_error_obs(err, assert_lines, file, None)
}

/// O4 (plan §6 O4, spec §2.5): the STRUCTURE-FIRST variant of
/// [`render_receipt_error`] — when the root's exit observation carries a
/// top-level require trap whose value is an integer, that value (at its
/// natural width; `assert_lines` compilation emits `require <line>` with
/// the line as the value, depth always 0) is resolved against the assert
/// table directly, without parsing the text. The TEXT path below is kept
/// byte-identical as the fallback: receipts without an observation (a
/// pre-O4 caller, a swallowed-record miss, or an Off-level run) behave
/// exactly as before, and an observation whose value misses the table (or
/// a u128 beyond u32) falls through to the same text parse — so every
/// output is either identical to the old form or strictly better informed.
pub fn render_receipt_error_obs(
    err: &str,
    assert_lines: &BTreeMap<u32, AssertSite>,
    file: &str,
    obs: Option<&vm::diag::ExitObservation>,
) -> String {
    // Structure first: a top-level (depth 0) require trap with an integer
    // value IS the assert-line number when the line was rewritten (plan
    // §3.1: assert compiles to `require <line-number>`; the value keeps the
    // trap's native width, so take it through u64/u128).
    if let Some(obs) = obs
        && let Some(trap) = &obs.trap
        && matches!(trap.kind, vm::diag::TrapKind::Require)
        && trap.depth == 0
        && let Some(v) = &trap.value
    {
        let n = match v {
            Value::U8(n) => Some(*n as u64),
            Value::U16(n) => Some(*n as u64),
            Value::U32(n) => Some(*n as u64),
            Value::U64(n) => Some(*n),
            Value::U128(n) => u64::try_from(*n).ok(),
            _ => None,
        };
        if let Some(n) = n
            && let Ok(line) = u32::try_from(n)
            && let Some(site) = assert_lines.get(&line)
        {
            return site.render(file);
        }
    }
    const PREFIX: &str = "require failed: ";
    if let Some(rest) = err.strip_prefix(PREFIX) {
        // The value renders with a type suffix (`74u8`); take leading digits.
        // u64 (not u32) so include-fragment shifted keys (WP2 F2.8, base
        // 1_000_000 × index) resolve.
        let digits: String = rest
            .trim()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(line) = digits.parse::<u64>()
            && let Ok(line) = u32::try_from(line)
            && let Some(site) = assert_lines.get(&line)
        {
            return site.render(file);
        }
    }
    err.to_string()
}

// ---------------------------------------------------------------------------

/// Amount text for lock lines: the fin form `1024:248` (what Amount::from
/// accepts back). Zero renders as `0:0`.
pub fn render_amount(a: &Amount) -> String {
    a.to_fin_string()
}

/// Storage key: ≤11 bytes → `0x` hex plaintext; longer → sha256 digest
/// preview (first 16 hex chars) so lines stay stable and short.
pub fn render_key(key: &[u8]) -> String {
    if key.len() <= 11 {
        format!("0x{}", hex::encode(key))
    } else {
        let d = sys::calculate_hash(key);
        format!("0x{}..", &hex::encode(d)[..16])
    }
}

/// Storage value: always full `0x` hex (values are user data, not keys).
pub fn render_value(v: &[u8]) -> String {
    format!("0x{}", hex::encode(v))
}

/// Print one receipt's logs (`<emitter>: <parts...>`). This is the live
/// log surface the test backend drives under `--verbose` (T9 D3: the
/// wording used to name a retired `--debug` print mode; T1 retired the
/// `print` shorthand, so the emitter/log form is the only rendering).
pub fn print_receipt_logs(receipt: &Receipt, names: &Names) {
    for log in &receipt.logs {
        let mut parts = log.parts.iter();
        let tag = parts.next().cloned().unwrap_or_default();
        let rest: Vec<&str> = parts.map(|s| s.as_str()).collect();
        let emitter = name_or_addr(&log.emitter, names);
        println!("  [{emitter}] log {}: {}", tag, rest.join(" "));
    }
}
