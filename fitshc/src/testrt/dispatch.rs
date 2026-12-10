//! The hook dispatcher (§3.4.6): argv shaping, the hook arms, the receipt /
//! log value helpers and the VM seam (`Context for TestRtHost` — the
//! external-lib routing of D-H2-1).

use std::collections::VecDeque;
use std::sync::Arc;

use base::{
    ActOut, Context, Env, ExecFrom, ExecutionServices, LogEntry, P2sh, StateLayer, TexLedger,
    Transaction, Vm, VmDiagLevel,
};
use field::{Address, Amount, BytesW2, Decode, Encode, Uint1};
use sys::{Ret, errf};
use vm::action::P2SHScriptProve;
use vm::contract::ContractAddrListW1;
use vm::ir as vir;
use vm::{Bytecode, CompoItem, ContractAddress, IRNode, Value, calc_func_sign};

use crate::runner::{ExecChain, LogRecord, Receipt};
use crate::txbuild;
use simcore::sim::simchain::ContractKvRead;

use super::argv_abi::{codegen_nodes, unpack_argv, value_ir_nodes};
use super::backend::name_or_addr_merged;
use super::fault::{SandboxTx, ViewCtx, ViewLayer};
use super::{Modifiers, TestRtHost, UpdatePayload};

use vm::fitshc::{MAIN_LIB_SLOT, TEST_LIB_SLOT};

/// The `test.view` payload's CALLEXTVIEW immediate: lib slot 1 = the view
/// target's addrlist position in the view VM (`run_view` builds
/// `[default, target]`). This is an ADDRESS-TABLE position (the view VM has
/// no external bindings), NOT the redirect band — deliberately a literal so
/// the redirect constants can never leak into it.
const VIEW_TARGET_LIB_IDX: u8 = 1;

impl<'a> TestRtHost<'a> {
    /// The maincall whose `calc_func_sign` equals the selector (REFACTOR
    /// §1.A.4). Unique by construction — the frontend's compile-time
    /// collision check rejects a section whose maincall names share a
    /// selector.
    fn maincall_of_selector(&self, selector: &[u8; 4]) -> Option<String> {
        self.section
            .maincalls
            .keys()
            .find(|n| calc_func_sign(n) == *selector)
            .cloned()
    }

    /// The main-slot dispatch (§1.A.4): selector reverse-lookup → the
    /// `submit_run` path. A miss is a host-internal fault (the compile-time
    /// face guarantees every spelled `main.<name>` resolves; reaching here
    /// unmatched means a hand-crafted or macro-expanded selector — the
    /// natural runtime error, §0.3).
    pub(super) fn dispatch_main(
        &mut self,
        selector: &[u8; 4],
        param: Value,
    ) -> Result<Value, sys::Error> {
        let args = unpack_argv(param);
        let Some(name) = self.maincall_of_selector(selector) else {
            return Err(self.fault(&format!(
                "main: no maincall of this section matches selector 0x{}",
                hex::encode(selector)
            )));
        };
        self.submit_run(&name, args)
    }
}

impl<'a> TestRtHost<'a> {
    /// FIX-PLAN WP9b F9.2 (K14): assert that SOME log observed in this root
    /// so far matches every pattern given. Patterns are positional:
    /// an `Address` is the emitter; the first text/integer is the TOPIC
    /// (exact match against `parts[0]`, accepting both the rendered 0x-hex
    /// and the readable text form); the second text/integer is a CONTAINS
    /// pattern over the whole rendered log line. A miss fails the root and
    /// prints the actual log list. Pure addition — `test.log` is untouched.
    ///
    /// BTP T5: a leading RECEIPT scopes the match to THAT transaction's
    /// logs. The receipt is looked up BY VALUE against this root's
    /// submission history (last equal receipt wins; a deploy receipt — the
    /// status map plus the `address` key — matches by its six status keys);
    /// a receipt that was never submitted here is a directed error. Without
    /// a leading receipt the root-wide behavior is unchanged.
    ///
    /// VM-boundary note (C7 shape): the receipt is a MAP (keys ok / error /
    /// code / gas_compute / gas_resource / gas_storage; deploys add
    /// `address`), so `test.expect_log(r, emitter, …)` carries the whole
    /// map as ONE argv value. Two spellings reach this hook (both resolved
    /// by [`Self::receipt_scope`]): the receipt map ALONE
    /// (`test.expect_log(r, …)`). Expanded six-value leading forms are a
    /// directed error. The retired positional-tuple spellings (`r[0]`, …)
    /// answer the frontend's directed subscript error before a run starts.
    fn expect_log(&self, args: &[Value]) -> Result<Value, sys::Error> {
        if args.is_empty() {
            return Err(self
                .fault("test.expect_log needs at least one pattern (emitter, topic or contains)"));
        }
        let scoped = self.receipt_scope(args, "test.expect_log")?;
        let consumed = scoped.map_or(0, |(_, n)| n);
        let patterns = &args[consumed..];
        let mut emitter: Option<Address> = None;
        let mut topic: Option<Vec<String>> = None;
        let mut contains: Option<Vec<String>> = None;
        let mut desc: Vec<String> = Vec::new();
        for (idx, arg) in patterns.iter().enumerate() {
            if let Value::Address(a) = arg {
                if emitter.is_some() {
                    return Err(self.fault("test.expect_log takes at most one emitter address"));
                }
                emitter = Some(*a);
                desc.push(format!(
                    "emitter {}",
                    name_or_addr_merged(a, &self.section.render_names)
                ));
                continue;
            }
            let cands = log_pattern_candidates(arg).ok_or_else(|| {
                self.fault(&format!(
                    "test.expect_log argument {idx} must be an address, \
                     a string/bytes topic or an integer"
                ))
            })?;
            if topic.is_none() {
                desc.push(format!("topic '{}'", cands[0]));
                topic = Some(cands);
            } else if contains.is_none() {
                desc.push(format!("contains '{}'", cands[0]));
                contains = Some(cands);
            } else {
                return Err(self.fault("test.expect_log takes at most emitter + topic + contains"));
            }
        }
        // The matching source: only the scoped receipt's logs, or — without a
        // receipt argument — every log this root observed so far.
        let source: &[LogRecord] = match &scoped {
            Some((rec, _)) => rec.logs.as_slice(),
            None => &self.seen_logs,
        };
        let hit = source.iter().any(|log| {
            emitter.is_none_or(|e| log.emitter == e)
                && topic.as_ref().is_none_or(|c| {
                    log.parts
                        .first()
                        .is_some_and(|first| c.iter().any(|x| x == first))
                })
                && contains.as_ref().is_none_or(|c| {
                    let joined = log.parts.join(" ");
                    c.iter().any(|x| joined.contains(x))
                })
        });
        if hit {
            return Ok(Value::Nil);
        }
        Err(self.fault(&format!(
            "test.expect_log: no log matches [{}] {}actual logs: {}",
            desc.join(", "),
            if scoped.is_some() {
                "in the given receipt; "
            } else {
                "in this root so far; "
            },
            render_log_list(source, &self.section.render_names),
        )))
    }

    /// BTP T5: resolve the receipt-scoped leading arguments of
    /// `test.expect_log` and the O4 `test.fail_*` hooks. `Ok(Some((rec,
    /// consumed)))` — the call carries a receipt that this root submitted;
    /// the LAST equal receipt is the match source and the first `consumed`
    /// arguments were the receipt. Two shapes are recognized (see the
    /// `expect_log` VM-boundary note): a receipt MAP as the single argument
    /// (carrying the six status keys — C7 shape). `Ok(None)` — no receipt
    /// shape present (the no-receipt behavior is unchanged). `Err` — a
    /// receipt-shaped call that was never submitted in this root, or a
    /// retired six-value expanded form.
    fn receipt_scope(
        &self,
        args: &[Value],
        surface: &str,
    ) -> Result<Option<(&super::ReceiptRecord, usize)>, sys::Error> {
        // Receipt map as one argv value (a single-argument call arrives
        // unpacked by `unpack_argv`).
        if let Some(v) = args.first()
            && let Some(items) = receipt_map_items(v)
        {
            return self
                .lookup_receipt(&items, surface)
                .map(|opt| opt.map(|rec| (rec, 1)));
        }
        // Retired six-value expansion (T10 / W3): directed error.
        if matches!(args.first(), Some(Value::Bool(_))) && args.len() >= 6 {
            return Err(self.fault(&format!(
                "{surface}: receipt must be the map form `r` (six-value expansion of r[\"ok\"], … is retired)"
            )));
        }
        Ok(None)
    }

    /// The by-value receipt lookup: the LAST history entry equal to `key`
    /// (the six status items in canonical key order; a deploy receipt's
    /// extra `address` key never takes part). Returns the whole
    /// [`ReceiptRecord`] — `expect_log` reads `.logs`, the O4 `test.fail_*`
    /// hooks read `.obs`, both under the same lookup law. `surface` names
    /// the calling hook in the directed-miss error (the expect_log callers
    /// keep the historic text byte-identical).
    fn lookup_receipt(
        &self,
        key: &[Value],
        surface: &str,
    ) -> Result<Option<&super::ReceiptRecord>, sys::Error> {
        let found = self
            .receipt_history
            .iter()
            .rev()
            .find(|past| past.items.as_slice() == key);
        match found {
            Some(rec) => Ok(Some(rec)),
            None => Err(self.fault(&format!(
                "{surface}: the given receipt was never submitted in this root \
                 (receipts match by value against this root's submissions)"
            ))),
        }
    }

    /// O4 (plan §4.8, orchestration §1.5): the structured failure facts of a
    /// submitted receipt — `test.fail_kind(r)` / `test.fail_code(r)` /
    /// `test.fail_value(r)`. The receipt rides the `expect_log` lookup law
    /// (by its six status items, LAST equal wins — two receipts whose six
    /// items are equal are indistinguishable; harmless here because every
    /// fact these hooks return is derivable from that same text and gas,
    /// plan §4.8).
    ///
    /// Returns (plan §4.8 table):
    /// - `fail_kind`: `"require" | "throw" | "abort" | "assert"` (the trap,
    ///   instruction-level, born at the production point — nested failures
    ///   penetrate, I4), `"return"` (a non-zero return rejected by the
    ///   zero-value rule), `"other"` (every other VM failure — OOG,
    ///   arithmetic, decode faults). Nil = the transaction SUCCEEDED or
    ///   never reached a VM entry (precheck failure, diag level Off, or the
    ///   success-dropped record).
    /// - `fail_code`: with a trap, the TRAP's code (150 / 151 — the inner
    ///   truth, not the carrier); without, the outermost entry's own code
    ///   (e.g. 95 on a nested carrier). The sentinel `DIAG_CODE_NONE` (0)
    ///   surfaces as `0` when the failure carries no numeric code (textual
    ///   rejections — non-zero returns, settle faults). Nil conditions as
    ///   `fail_kind`.
    /// - `fail_value`: the trap's value (require's errorValue / throw's
    ///   value; abort/assert carry none), else the rejected original return
    ///   value; nil otherwise.
    fn fail_fact(&mut self, hook: &str, args: &[Value]) -> Result<Value, sys::Error> {
        let rec = self.fail_receipt(args, hook)?;
        // nil conditions (§4.8): a successful transaction, or no observation
        // (precheck failure / Off level / success-dropped record).
        let ok = matches!(rec.items.first(), Some(Value::Bool(true)));
        let Some(obs) = rec.obs.as_ref().filter(|_| !ok) else {
            return Ok(Value::Nil);
        };
        Ok(match hook {
            "fail_kind" => Value::Bytes(fail_kind_text(obs).as_bytes().to_vec()),
            "fail_code" => match &obs.trap {
                Some(trap) => Value::U16(trap.code),
                None => Value::U16(obs.code),
            },
            _ => match &obs.trap {
                // fail_value
                Some(trap) => trap.value.clone().unwrap_or(Value::Nil),
                None => obs.returned.clone().unwrap_or(Value::Nil),
            },
        })
    }

    /// The `fail_*` receipt lookup: the same two shapes as
    /// [`Self::receipt_scope`], but a receipt is REQUIRED (the hooks have no
    /// receipt-less form) and the miss message names the hook. The deploy
    /// receipt's `address` key needs no special case since C7: the whole
    /// map is ONE argv value, so `test.fail_kind(r)` carries the deploy
    /// receipt exactly like a submit receipt (the lookup matches by the six
    /// status keys). Any OTHER trailing argument is a directed error.
    fn fail_receipt(
        &self,
        args: &[Value],
        hook: &str,
    ) -> Result<&super::ReceiptRecord, sys::Error> {
        let surface = format!("test.{hook}");
        let scoped = self.receipt_scope(args, &surface)?;
        let Some((rec, consumed)) = scoped else {
            return Err(self.fault(&format!(
                "test.{hook} takes one receipt (the `main.*()` receipt map `r`, or its \
                 six status values expanded — the same shapes as test.expect_log)"
            )));
        };
        if consumed != args.len() {
            return Err(self.fault(&format!(
                "test.{hook} takes ONLY the receipt (got {} trailing arguments)",
                args.len() - consumed
            )));
        }
        Ok(rec)
    }

    /// `test.view` (D-H2-4): read-only CALLEXTVIEW over a snapshot copy of
    /// the fork — no transaction, no segment.
    ///
    /// BTP T5: `fname` is ALWAYS a UTF-8 function name resolved through
    /// `calc_func_sign`. A 4-byte name no longer doubles as a raw selector
    /// (that ambiguity routed `test.view(App, "ping", …)` — and any other
    /// 4-byte name — to the WRONG function); raw selectors go through
    /// `test.view_raw`.
    fn submit_view(
        &mut self,
        target: Address,
        fname: &[u8],
        args: &[Value],
    ) -> Result<Value, sys::Error> {
        // T6: printable-ASCII UTF-8 → function name; exactly 4 non-name
        // bytes → raw selector (former view_raw). Keeps "quad"/"ping" on
        // the name path while hex selectors stay raw.
        let selector = if fname.iter().all(|&a| a == 10 || (32..=126).contains(&a)) {
            let name = std::str::from_utf8(fname).map_err(|_| {
                self.fault("test.view fn must be a UTF-8 function name or exactly 4 selector bytes")
            })?;
            calc_func_sign(name)
        } else if fname.len() == 4 {
            let s: [u8; 4] = fname.try_into().expect("len checked");
            s
        } else {
            return Err(self
                .fault("test.view fn must be a UTF-8 function name or exactly 4 selector bytes"));
        };
        self.run_view(target, selector, args)
    }

    /// The shared view engine: pack the argv, run the CALLEXTVIEW over the
    /// fork snapshot (`D-H2-4`).
    fn run_view(
        &mut self,
        target: Address,
        selector: [u8; 4],
        args: &[Value],
    ) -> Result<Value, sys::Error> {
        let mut nodes: Vec<Box<dyn IRNode>> = Vec::new();
        let pack = |nodes: &mut Vec<Box<dyn IRNode>>| -> Result<(), sys::Error> {
            match args.len() {
                0 => nodes.push(vir::push_nil()),
                1 => value_ir_nodes(&args[0], nodes)
                    .map_err(|e| self.fault(&format!("test.view: {e}")))?,
                n => {
                    for a in args {
                        value_ir_nodes(a, nodes)
                            .map_err(|e| self.fault(&format!("test.view: {e}")))?;
                    }
                    nodes.push(vir::push_num(n as u128));
                    nodes.push(vir::push_inst(Bytecode::PACKTUPLE));
                }
            }
            Ok(())
        };
        pack(&mut nodes)?;
        let mut codes = match codegen_nodes(&nodes) {
            Ok(c) => c,
            Err(e) => return Err(self.fault(&format!("test.view: {e}"))),
        };
        codes.push(Bytecode::CALLEXTVIEW as u8);
        codes.push(VIEW_TARGET_LIB_IDX); // addrlist position of the view target
        codes.extend_from_slice(&selector);
        codes.push(Bytecode::RET as u8);
        // BUILD-TEST-PLAN T7 (§10.9): the view reads the fork's settled
        // disk through `read_view()` (a frozen root — no full-disk copy);
        // writes land in the layer's overlay and never touch the disk.
        let height = self.chain.height();
        let layer = ViewLayer::new(self.chain.read_view());
        // V7: diag level rides assign_vm — no post-create set_diag_level.
        let vm = self
            .chain
            .assign_vm(height, VmDiagLevel::Full)
            .ok_or_else(|| self.fault("assigning the view VM failed"))?;
        let mut env = Env::default();
        // V12: SandboxTx Context — env.tx.ty holds the VM entry floor (3).
        env.tx.ty = 3;
        env.tx.main = Address::default();
        env.tx.addrs = vec![Address::default(), target];
        env.block.height = height;
        let mut vctx = ViewCtx {
            services: self.services.clone(),
            vm: Some(vm),
            layer,
            tx_stub: SandboxTx(Address::default()),
            exec_from: ExecFrom::Top,
            tex: TexLedger::default(),
            env,
        };
        match vm::main_call(&mut vctx, vm::CodeType::Bytecode, Arc::from(codes)) {
            Ok((_, v)) => Ok(v),
            Err(e) => Err(self.fault(&format!(
                "test.view {}:{}: {e}",
                target.to_readable(),
                hex::encode(selector)
            ))),
        }
    }

    // ---- hook argument shapers ----

    fn arg_addr(args: &[Value], what: &str) -> Result<Address, sys::Error> {
        Self::arg_addr_at(args, 0, what)
    }

    fn arg_addr_at(args: &[Value], idx: usize, what: &str) -> Result<Address, sys::Error> {
        match args.get(idx) {
            Some(Value::Address(a)) => Ok(*a),
            _ => Err(sys::Error::fault(format!(
                "{what} argument {idx} must be an address"
            ))),
        }
    }

    fn arg_u64(args: &[Value], idx: usize, what: &str) -> Result<u64, sys::Error> {
        let v = args
            .get(idx)
            .ok_or_else(|| sys::Error::fault(format!("{what}: missing argument {idx}")))?;
        match v {
            Value::U8(n) => Ok(*n as u64),
            Value::U16(n) => Ok(*n as u64),
            Value::U32(n) => Ok(*n as u64),
            Value::U64(n) => Ok(*n),
            _ => Err(sys::Error::fault(format!(
                "{what} argument {idx} must be an unsigned integer"
            ))),
        }
    }

    fn arg_amount(args: &[Value], idx: usize, what: &str) -> Result<Amount, sys::Error> {
        match args.get(idx) {
            Some(Value::Bytes(b)) => {
                let (amt, used) = Amount::decode(b)
                    .map_err(|e| sys::Error::fault(format!("{what} amount bytes invalid: {e}")))?;
                if used != b.len() {
                    return Err(sys::Error::fault(format!(
                        "{what} amount bytes carry trailing data"
                    )));
                }
                Ok(amt)
            }
            // C4: the amount literal (`100hac` / `100h248`) emits the
            // canonical Amount bytes directly, so the bytes arm carries it.
            // A plain unsigned integer counts zhu — the plain-integer
            // spelling: `coin_u128(v, UNIT_ZHU)` is the exact constructor
            // the `zhu_to_hac` / `unit_to_hac` natives wrap, so a bare
            // integer and the unit-suffix literal land value-identically
            // in every amount slot (same canonical bytes, same
            // setting-line text).
            Some(Value::U8(n)) => Ok(Amount::coin_u128(*n as u128, field::UNIT_ZHU)),
            Some(Value::U16(n)) => Ok(Amount::coin_u128(*n as u128, field::UNIT_ZHU)),
            Some(Value::U32(n)) => Ok(Amount::coin_u128(*n as u128, field::UNIT_ZHU)),
            Some(Value::U64(n)) => Ok(Amount::coin_u128(*n as u128, field::UNIT_ZHU)),
            Some(Value::U128(n)) => Ok(Amount::coin_u128(*n, field::UNIT_ZHU)),
            _ => Err(sys::Error::fault(format!(
                "{what} argument {idx} must be Amount bytes or a zhu integer (the Nhac amount literal / zhu_to_hac form)"
            ))),
        }
    }

    fn arg_bytes(args: &[Value], idx: usize, what: &str) -> Result<Vec<u8>, sys::Error> {
        match args.get(idx) {
            Some(Value::Bytes(b)) => Ok(b.clone()),
            _ => Err(sys::Error::fault(format!(
                "{what} argument {idx} must be bytes"
            ))),
        }
    }

    // ---- the dispatcher (§3.4.6 hook table) ----

    pub(super) fn dispatch(
        &mut self,
        selector: &[u8; 4],
        param: Value,
    ) -> Result<Value, sys::Error> {
        let args = unpack_argv(param);
        // F8.9: the hook table drives the dispatch — one selector → name
        // lookup, then a name arm per hook (adding a hook = one row in
        // `HOOK_NAMES` + one arm here; behavior is byte-identical to the
        // former per-field chain: same selectors, same arms, same order of
        // checks).
        let hook = self.hooks.name_of(selector);
        match hook {
            // REFACTOR §1.A.2: the `run` hook is retired — maincall submits ride
            // the `main` slot (see `external_call`), never this hook table.
            "new_tx" => {
                // §1.B.3: reset the whole envelope draft to system defaults
                // (by/gas/signers/message/blob) — returns Nil.
                self.mods = Modifiers::default();
                Ok(Value::Nil)
            }
            // FIX WP10 F10.1: `test.update(contract, "source stem")` (the
            // raw-payload `update_payload` form is retired, GP-T456 T5).
            "update" => self.hook_update(hook, &args),
            // FIX WP10 F10.2: `test.attach_transfer*(..)` accumulates same-tx
            // transfers in the envelope draft (declaration order preserved; the
            // `_post` forms sit after the main call). `test.new_tx()` clears them.
            "attach_transfer"
            | "attach_transfer_sat"
            | "attach_transfer_asset"
            | "attach_transfer_post"
            | "attach_transfer_sat_post"
            | "attach_transfer_asset_post" => self.hook_attach_transfer(hook, &args),
            "deploy" => self.hook_deploy(&args),
            "advance" => self.hook_advance(&args),
            "advance_to" => self.hook_advance_to(&args),
            "by" => {
                let addr = Self::arg_addr(&args, "test.by")?;
                let account = self
                    .account_name_of_addr(&addr)
                    .map_err(|e| self.fault(&e))?;
                self.mods.by = Some(account);
                Ok(Value::Nil)
            }
            "signers" => self.hook_signers(&args),
            "gas" => self.hook_gas(&args),
            "fee" => self.hook_fee(&args),
            "message" | "blob" => self.hook_message_blob(hook, &args),
            "set_hac" | "set_sat" | "set_asset" | "set_diamonds" | "set_storage" => {
                self.hook_setting(hook, &args)
            }
            "storage" => self.hook_storage(&args),
            "balance_hac" | "balance_sat" | "balance_fungible" | "balance_diamonds" => {
                self.hook_balance(hook, &args)
            }
            "view" => {
                let target = Self::arg_addr(&args, "test.view")?;
                let fname = Self::arg_bytes(&args, 1, "test.view")?;
                self.submit_view(target, &fname, &args[2..])
            }
            // BTP T5: the raw-selector sibling — arg 1 is the exact 4-byte
            // selector, taken verbatim (never a UTF-8 name).
            "view_raw" => Err(self.fault(
                "test.view_raw is retired; use test.view(target, selector_or_name, args…) (exactly 4 bytes = raw selector)",
            )),
            "height" => Ok(Value::U64(self.chain.height())),
            "log" => {
                let parts: Vec<String> = args.iter().map(crate::simexec::value_text).collect();
                self.live_print(&format!("  [test] log {}", parts.join(" ")));
                Ok(Value::Nil)
            }
            "expect_log" => self.expect_log(&args),
            // O4 (plan §4.8): the structured failure facts — one arm for all
            // three hooks (they share the receipt lookup and differ only in
            // the projected field, see `fail_fact`).
            "fail_kind" | "fail_code" | "fail_value" => self.fail_fact(hook, &args),
            "unlock" => self.hook_unlock(&args),
            "submit" => self.hook_submit(&args),
            _ => Err(self.fault(&format!(
                "unknown test hook 0x{} ({})",
                hex::encode(selector),
                self.hooks.name_of(selector)
            ))),
        }
    }

    /// FIX WP10 F10.1: `test.update(contract, "source stem")` — compile the new
    /// contract object and submit the derived delta as a ContractUpdate.
    /// (The raw-payload `update_payload` form is retired, GP-T456 T5.)
    fn hook_update(&mut self, hook: &str, args: &[Value]) -> Result<Value, sys::Error> {
        let target = Self::arg_addr(args, "test.update")?;
        let name = self
            .names
            .contracts
            .iter()
            .find(|(_, a)| **a == target)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| target.to_readable());
        if args.len() != 2 {
            return Err(self.fault(&format!("{hook} takes 2 arguments (contract, source stem)")));
        }
        let payload = match args.get(1) {
            Some(Value::Bytes(b)) => match String::from_utf8(b.clone()) {
                Ok(stem) => UpdatePayload::Source(stem),
                Err(_) => return Err(self.fault("test.update source stem must be UTF-8")),
            },
            _ => return Err(self.fault("test.update takes (contract, source stem bytes)")),
        };
        self.submit_update(&name, target, payload)
    }

    /// FIX WP10 F10.2: `test.attach_transfer*(..)` — same-tx transfers, accumulated
    /// in the envelope draft in declaration order (`_post` forms sit after the
    /// main call). `test.new_tx()` clears them.
    fn hook_attach_transfer(&mut self, hook: &str, args: &[Value]) -> Result<Value, sys::Error> {
        let post = matches!(
            hook,
            "attach_transfer_post" | "attach_transfer_sat_post" | "attach_transfer_asset_post"
        );
        let spec = if matches!(hook, "attach_transfer" | "attach_transfer_post") {
            if args.len() >= 3 {
                txbuild::TransferSpec::HacFromTo {
                    from: Self::arg_addr_at(args, 0, hook)?,
                    to: Self::arg_addr_at(args, 1, hook)?,
                    amount: Self::arg_amount(args, 2, hook)?,
                }
            } else {
                txbuild::TransferSpec::Hac {
                    to: Self::arg_addr(args, hook)?,
                    amount: Self::arg_amount(args, 1, hook)?,
                }
            }
        } else if matches!(hook, "attach_transfer_sat" | "attach_transfer_sat_post") {
            if args.len() >= 3 {
                let satoshi = Self::arg_u64(args, 2, hook)?;
                if satoshi > field::SATOSHI_MAX {
                    return Err(self.fault(&format!(
                        "{hook}: {satoshi} SAT exceeds the {} ceiling",
                        field::SATOSHI_MAX
                    )));
                }
                txbuild::TransferSpec::SatFromTo {
                    from: Self::arg_addr_at(args, 0, hook)?,
                    to: Self::arg_addr_at(args, 1, hook)?,
                    satoshi,
                }
            } else {
                let satoshi = Self::arg_u64(args, 1, hook)?;
                if satoshi > field::SATOSHI_MAX {
                    return Err(self.fault(&format!(
                        "{hook}: {satoshi} SAT exceeds the {} ceiling",
                        field::SATOSHI_MAX
                    )));
                }
                txbuild::TransferSpec::Sat {
                    to: Self::arg_addr(args, hook)?,
                    satoshi,
                }
            }
        } else if args.len() >= 4 {
            txbuild::TransferSpec::AssetFromTo {
                from: Self::arg_addr_at(args, 0, hook)?,
                to: Self::arg_addr_at(args, 1, hook)?,
                serial: Self::arg_u64(args, 2, hook)?,
                atoms: Self::arg_u64(args, 3, hook)?,
            }
        } else {
            txbuild::TransferSpec::Asset {
                to: Self::arg_addr(args, hook)?,
                serial: Self::arg_u64(args, 1, hook)?,
                atoms: Self::arg_u64(args, 2, hook)?,
            }
        };
        if post {
            self.mods.transfers_after.push(spec);
        } else {
            self.mods.transfers_before.push(spec);
        }
        Ok(Value::Nil)
    }

    /// `test.deploy(name, construct?)`: submit one contract deploy (see
    /// [`Self::submit_deploy`]).
    fn hook_deploy(&mut self, args: &[Value]) -> Result<Value, sys::Error> {
        let name = match args.first() {
            Some(Value::Bytes(b)) => {
                String::from_utf8(b.clone()).map_err(|_| self.fault("deploy name must be UTF-8"))?
            }
            _ => return Err(self.fault("test.deploy takes a contract name")),
        };
        // REFACTOR §2: `deploy(name, construct?)` — the two-argument form
        // is now the rule; a third argument is a directed error (same
        // text as the compile-time site pre-check).
        if args.len() > 2 {
            return Err(self.fault("test.deploy takes at most 2 arguments"));
        }
        let construct = match args.get(1) {
            Some(Value::Bytes(b)) => b.clone(),
            None | Some(Value::Nil) => Vec::new(),
            _ => return Err(self.fault("test.deploy construct argument must be bytes")),
        };
        self.submit_deploy(&name, &construct)
    }

    /// `test.advance(n)`: push n empty blocks (see [`Self::submit_advance`]).
    fn hook_advance(&mut self, args: &[Value]) -> Result<Value, sys::Error> {
        let n = match args.first() {
            Some(Value::U8(n)) => *n as u64,
            Some(Value::U16(n)) => *n as u64,
            Some(Value::U32(n)) => *n as u64,
            Some(Value::U64(n)) => *n,
            _ => return Err(self.fault("test.advance takes a block count")),
        };
        if n == 0 {
            return Err(self.fault("test.advance needs at least one block"));
        }
        self.submit_advance(n, "test.advance")?;
        Ok(Value::Nil)
    }

    /// FIX WP9b F9.5 (K13): `test.advance_to(h)` — absolute-height sugar over the
    /// relative `test.advance`. The conversion happens here; the relative
    /// advance machinery (segment/height law) is unchanged.
    fn hook_advance_to(&mut self, args: &[Value]) -> Result<Value, sys::Error> {
        // FIX-PLAN WP9b F9.5 (K13): absolute-height sugar over the
        // relative `test.advance`. The conversion happens here; the
        // relative advance machinery (segment/height law) is unchanged.
        let n = Self::arg_u64(args, 0, "test.advance_to")?;
        let cur = self.chain.height();
        if n < cur {
            return Err(self.fault(&format!(
                "test.advance_to: target height {n} is below the current height {cur}"
            )));
        }
        if n > cur {
            self.submit_advance(n - cur, "test.advance_to")?;
        }
        Ok(Value::Nil)
    }

    /// `test.signers([addr..])`: set the envelope draft's signer list.
    fn hook_signers(&mut self, args: &[Value]) -> Result<Value, sys::Error> {
        let list = match args.first() {
            Some(Value::Compo(c)) if c.is_list() => c
                .list_ref()
                .map_err(|e| self.fault(&format!("test.signers: {e}")))?
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            _ => return Err(self.fault("test.signers takes a list of addresses")),
        };
        let mut names = Vec::new();
        for item in list {
            let Value::Address(a) = item else {
                return Err(self.fault("test.signers takes a list of addresses"));
            };
            let n = self.account_name_of_addr(&a).map_err(|e| self.fault(&e))?;
            names.push(n);
        }
        self.mods.signers = names;
        Ok(Value::Nil)
    }

    /// `test.gas(n)`: the envelope draft's per-tx gas ceiling.
    fn hook_gas(&mut self, args: &[Value]) -> Result<Value, sys::Error> {
        // Integer literals take their natural width (99 → u8), so the
        // hook accepts any unsigned width up to the u8 gas ceiling.
        let g = Self::arg_u64(args, 0, "test.gas")?;
        if g > u8::MAX as u64 {
            return Err(self.fault("test.gas exceeds the u8 gas ceiling"));
        }
        self.mods.gas = Some(g as u8);
        Ok(Value::Nil)
    }

    /// Golden T7 C3 (was BTP T5 / WP9b F9.1 amount TEXT): `test.fee` takes an
    /// Amount VALUE — the same input law as `test.set_hac`.
    fn hook_fee(&mut self, args: &[Value]) -> Result<Value, sys::Error> {
        // Golden T7 C3 (was BTP T5 / WP9b F9.1 amount TEXT): `test.fee`
        // takes an Amount VALUE — the same input law as `test.set_hac`
        // (`zhu_to_hac` / `unit_to_hac` / … bytes, and since C4 the
        // amount literal directly: `test.fee(1hac)` hands the
        // literal's canonical Amount bytes to `arg_amount`). The
        // retired text form (`"1:248"`) gets no directed hint: it
        // fails `arg_amount`'s decode with the generic shape error,
        // like any other non-Amount bytes. `test.new_tx()` still
        // resets the draft to the file default (1:240).
        let amt = Self::arg_amount(args, 0, "test.fee")?;
        if amt.is_negative() {
            return Err(self.fault("test.fee: amount is negative"));
        }
        self.mods.fee = Some(amt);
        Ok(Value::Nil)
    }

    /// `test.message` / `test.blob`: append one entry to the envelope draft
    /// (append semantics — one tx may carry several), under the §3.4.8 caps.
    fn hook_message_blob(&mut self, hook: &str, args: &[Value]) -> Result<Value, sys::Error> {
        let b = Self::arg_bytes(args, 0, "test.message/blob")?;
        let (cap, what) = if hook == "message" {
            (self.guards.message_max, "test.message")
        } else {
            (self.guards.blob_max, "test.blob")
        };
        if b.len() > cap {
            return Err(self.fault(&format!(
                "{what} size {} exceeds the cap {cap} (guard, not truncation)",
                b.len()
            )));
        }
        if hook == "message" {
            self.mods.messages.push(b);
        } else {
            self.mods.blobs.push(b);
        }
        Ok(Value::Nil)
    }

    /// The balance/STORAGE SETTING hooks (`test.set_hac` / `set_sat` /
    /// `set_asset` / `set_diamonds` / `set_storage`): apply the write to the
    /// fork and record the lock setting line. One method per hook family —
    /// the arm set equals the hook names routed here.
    fn hook_setting(&mut self, hook: &str, args: &[Value]) -> Result<Value, sys::Error> {
        match hook {
            "set_hac" => {
                let who = Self::arg_addr(args, "test.set_hac")?;
                let amt = Self::arg_amount(args, 1, "test.set_hac")?;
                self.chain
                    .set_hac(&who, &amt)
                    .map_err(|e| self.fault(&format!("test.set_hac: {e}")))?;
                self.push_setting_line(format!(
                    "hac {} = {}",
                    name_or_addr_merged(&who, &self.section.render_names),
                    crate::runner::render_amount(&amt)
                ));
                Ok(Value::Nil)
            }
            "set_sat" => {
                let who = Self::arg_addr(args, "test.set_sat")?;
                let sat = Self::arg_u64(args, 1, "test.set_sat")?;
                self.chain
                    .set_sat(&who, sat)
                    .map_err(|e| self.fault(&format!("test.set_sat: {e}")))?;
                self.push_setting_line(format!(
                    "sat {} = {sat}",
                    name_or_addr_merged(&who, &self.section.render_names)
                ));
                Ok(Value::Nil)
            }
            "set_asset" => {
                let who = Self::arg_addr(args, "test.set_asset")?;
                let serial = Self::arg_u64(args, 1, "test.set_asset")?;
                let amt = Self::arg_amount(args, 2, "test.set_asset")?;
                self.chain
                    .set_asset(&who, serial, &amt)
                    .map_err(|e| self.fault(&format!("test.set_asset: {e}")))?;
                // The balance-setting law (DEF-TESTRT-3, old `record_balance_
                // setting`): `asset <who> = <serial> <amount_text>` — whole-MEI
                // values render as the plain integer (the old DSL kept the text
                // verbatim; e.g. "100"), anything finer as the canonical
                // `value:unit` form (same atom count either way).
                self.push_setting_line(format!(
                    "asset {} = {serial} {}",
                    name_or_addr_merged(&who, &self.section.render_names),
                    asset_amount_text(&amt)
                ));
                Ok(Value::Nil)
            }
            "set_diamonds" => {
                let who = Self::arg_addr(args, "test.set_diamonds")?;
                let list = match args.get(1) {
                    Some(Value::Compo(c)) if c.is_list() => c
                        .list_ref()
                        .map_err(|e| self.fault(&format!("test.set_diamonds: {e}")))?
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>(),
                    _ => return Err(self.fault("test.set_diamonds takes a list of names")),
                };
                let mut names = Vec::new();
                for item in list {
                    let Value::Bytes(b) = item else {
                        return Err(self.fault("test.set_diamonds takes a list of names"));
                    };
                    names.push(
                        String::from_utf8(b)
                            .map_err(|_| self.fault("test.set_diamonds names must be UTF-8"))?,
                    );
                }
                self.chain
                    .set_diamonds(&who, &names)
                    .map_err(|e| self.fault(&format!("test.set_diamonds: {e}")))?;
                self.push_setting_line(format!(
                    "diamond {} = [{}]",
                    name_or_addr_merged(&who, &self.section.render_names),
                    names.join(", ")
                ));
                Ok(Value::Nil)
            }
            "set_storage" => {
                let contract = Self::arg_addr(args, "test.set_storage")?;
                let key = Self::arg_bytes(args, 1, "test.set_storage")?;
                let value = Self::arg_bytes(args, 2, "test.set_storage")?;
                crate::runner::ExecChain::set_storage(&mut self.chain, &contract, &key, &value)
                    .map_err(|e| self.fault(&format!("test.set_storage: {e}")))?;
                self.push_setting_line(format!(
                    "storage {} {} = {}",
                    name_or_addr_merged(&contract, &self.section.render_names),
                    crate::runner::render_key(&key),
                    crate::runner::render_value(&value)
                ));
                Ok(Value::Nil)
            }
            _ => unreachable!("hook table routes only the set_* hooks here"),
        }
    }

    /// T12: `test.storage(target, key)` — the persistent-KV READ symmetric to
    /// `test.set_storage`: same target/key space, same value encoding.
    /// Reads the settled fork disk at the current height, classified the
    /// way the contract-side `storage.get` (`VMState::sload`) sees it:
    /// absent (never written, or rent settled to zero) → Nil; live → the
    /// stored value; recoverable (live credit burnt, recover credit left)
    /// → the directed `StorageNotActive` fault. A pure read: no segment,
    /// no setting line, no receipt — observable state without footprint.
    fn hook_storage(&mut self, args: &[Value]) -> Result<Value, sys::Error> {
        let contract = Self::arg_addr(args, "test.storage")?;
        let key = Self::arg_bytes(args, 1, "test.storage")?;
        // Contract-address check (same directed face as before V9): accounts
        // are not storage targets.
        let _cadr = vm::ContractAddress::from_addr(contract)
            .map_err(|e| self.fault(&format!("test.storage: {e}")))?;
        let read = self
            .chain
            .get_contract_kv(&contract, &Value::Bytes(key))
            .map_err(|e| self.fault(&format!("test.storage: {e}")))?;
        Ok(match read {
            ContractKvRead::Active(v) => v,
            ContractKvRead::Absent => Value::Nil,
            ContractKvRead::Recoverable(_) => {
                return Err(self.fault(
                    "test.storage: storage not active (live credit burnt, \
                 recover credit remains — the contract-side read faults too)",
                ));
            }
        })
    }

    /// The balance READ hooks (`test.balance_hac` / `balance_sat` /
    /// `balance_fungible` / `balance_diamonds`): pure reads of the settled
    /// fork state, no receipt, no segment.
    fn hook_balance(&mut self, hook: &str, args: &[Value]) -> Result<Value, sys::Error> {
        match hook {
            "balance_hac" => {
                let who = Self::arg_addr(args, "test.balance_hac")?;
                let balance = self
                    .chain
                    .balance(&who)
                    .map_err(|e| self.fault(&format!("test.balance_hac: {e}")))?;
                let amt = balance.map(|b| b.hacash).unwrap_or_else(Amount::zero);
                Ok(Value::Bytes(amt.encode()))
            }
            "balance_sat" => {
                let who = Self::arg_addr(args, "test.balance_sat")?;
                let balance = self
                    .chain
                    .balance(&who)
                    .map_err(|e| self.fault(&format!("test.balance_sat: {e}")))?;
                let sat = balance.map(|b| b.satoshi.to_satoshi().uint()).unwrap_or(0);
                Ok(Value::U64(sat))
            }
            "balance_fungible" => {
                let who = Self::arg_addr(args, "test.balance_fungible")?;
                let serial = Self::arg_u64(args, 1, "test.balance_fungible")?;
                let balance = self
                    .chain
                    .balance(&who)
                    .map_err(|e| self.fault(&format!("test.balance_fungible: {e}")))?;
                // The fungible model the contract functions expose (raw serial
                // in, the host owns the encoding): serial 1 = HAC in zhu,
                // 2 = satoshi, anything else = the asset's zhu-atom count.
                let read = match serial {
                    1 => balance
                        .map(|b| b.hacash.to_zhu_u128().unwrap_or(0))
                        .unwrap_or(0),
                    2 => balance
                        .map(|b| b.satoshi.to_satoshi().uint() as u128)
                        .unwrap_or(0),
                    _ => balance
                        .and_then(|b| {
                            b.assets
                                .as_list()
                                .iter()
                                .find(|a| a.serial.uint() == serial)
                                .map(|a| a.amount.uint() as u128)
                        })
                        .unwrap_or(0),
                };
                Ok(Value::U128(read))
            }
            "balance_diamonds" => {
                let who = Self::arg_addr(args, "test.balance_diamonds")?;
                // The owned-list record (0x10 || addr) carries the real names —
                // the same source the lock lines render from.
                let mut key = vec![0x10u8];
                key.extend_from_slice(who.as_bytes());
                let raw = self
                    .chain
                    .state_get(&key)
                    .map_err(|e| self.fault(&format!("test.balance_diamonds: {e}")))?;
                let names: VecDeque<Value> = raw
                    .and_then(|r| {
                        field::DiamondOwnedForm::decode(&r).ok().map(|(f, _)| {
                            f.names
                                .as_ref()
                                .chunks_exact(field::DiamondName::SIZE)
                                .map(|c| Value::Bytes(c.to_vec()))
                                .collect::<VecDeque<_>>()
                        })
                    })
                    .unwrap_or_default();
                Ok(Value::Compo(
                    CompoItem::list(names).map_err(|e| self.fault(&format!("{e}")))?,
                ))
            }
            _ => unreachable!("hook table routes only the balance_* hooks here"),
        }
    }

    /// `test.unlock(addr, leaf, witness?)`: stage a P2SH unlock proof onto the
    /// envelope draft (prepended on the next submit).
    fn hook_unlock(&mut self, args: &[Value]) -> Result<Value, sys::Error> {
        let addr = Self::arg_addr(args, "test.unlock")?;
        let script =
            self.section.lockscripts.get(&addr).ok_or_else(|| {
                self.fault("test.unlock: address is not an instantiated lockscript")
            })?;
        let leaf = match args.get(1) {
            Some(Value::Bytes(b)) => {
                let name = String::from_utf8(b.clone())
                    .map_err(|_| self.fault("test.unlock leaf name must be UTF-8"))?;
                script
                    .leaves
                    .iter()
                    .find(|l| l.name == name)
                    .ok_or_else(|| self.fault(&format!("test.unlock: no leaf named '{name}'")))?
            }
            Some(Value::U8(n)) => script
                .leaves
                .get(*n as usize)
                .ok_or_else(|| self.fault(&format!("test.unlock: leaf index {n} out of range")))?,
            Some(Value::U16(n)) => script
                .leaves
                .get(*n as usize)
                .ok_or_else(|| self.fault(&format!("test.unlock: leaf index {n} out of range")))?,
            Some(Value::U32(n)) => script
                .leaves
                .get(*n as usize)
                .ok_or_else(|| self.fault(&format!("test.unlock: leaf index {n} out of range")))?,
            Some(Value::U64(n)) => {
                let idx = usize::try_from(*n).unwrap_or(usize::MAX);
                script.leaves.get(idx).ok_or_else(|| {
                    self.fault(&format!("test.unlock: leaf index {n} out of range"))
                })?
            }
            _ => {
                return Err(self.fault("test.unlock takes (addr, leaf name or index, witness?)"));
            }
        };
        let witness = match args.get(2) {
            None | Some(Value::Nil) => Vec::new(),
            Some(v) => crate::witness::encode_witness(v)
                .map_err(|e| self.fault(&format!("test.unlock witness: {e}")))?,
        };
        let addrs: Vec<ContractAddress> = leaf
            .libs
            .iter()
            .map(|a| {
                ContractAddress::from_addr(*a)
                    .map_err(|e| self.fault(&format!("test.unlock lib: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let adrlibs = ContractAddrListW1::from(addrs)
            .map_err(|e| self.fault(&format!("test.unlock libs: {e}")))?;
        let mut prove = P2SHScriptProve::new();
        prove.argvkey =
            BytesW2::from(witness).map_err(|e| self.fault(&format!("test.unlock witness: {e}")))?;
        prove.adrlibs = adrlibs;
        prove.codeconf = Uint1::from(leaf.codeconf.raw());
        prove.lockbox = BytesW2::from(leaf.lockbox.clone())
            .map_err(|e| self.fault(&format!("test.unlock lockbox: {e}")))?;
        prove.merkels = leaf.proof.clone();
        self.mods.p2sh_proves.push((addr, prove));
        Ok(Value::Nil)
    }

    /// T5: `test.submit()` submits the draft; `test.submit({…})` takes one
    /// map with keys `call`, `args`, `by`, `gas`, `fee`, `signers`,
    /// `message`, `blob`. The seven-positional form is retired.
    fn hook_submit(&mut self, args: &[Value]) -> Result<Value, sys::Error> {
        if args.is_empty() {
            return self.submit_envelope_only();
        }
        if args.len() != 1 {
            return Err(self.fault(
                "test.submit takes zero arguments (submit the current draft) or one map \
                 with keys: call, args, by, gas, fee, signers, message, blob",
            ));
        }
        self.hook_submit_map(&args[0])
    }

    fn hook_submit_map(&mut self, map_v: &Value) -> Result<Value, sys::Error> {
        let Value::Compo(c) = map_v else {
            return Err(self.fault(
                "test.submit takes zero arguments or one map with keys: \
                 call, args, by, gas, fee, signers, message, blob",
            ));
        };
        if !c.is_map() {
            return Err(self.fault(
                "test.submit takes zero arguments or one map with keys: \
                 call, args, by, gas, fee, signers, message, blob",
            ));
        }
        let map = c
            .map_ref()
            .map_err(|e| self.fault(&format!("test.submit: {e}")))?;
        let mut env = self.mods.clone();
        let mut call_name: Option<String> = None;
        let mut call_args: Vec<Value> = Vec::new();
        for (k, v) in map.iter() {
            let key = String::from_utf8_lossy(k);
            match key.as_ref() {
                "call" => {
                    let Value::Bytes(b) = v else {
                        return Err(self.fault("test.submit map key 'call' must be a UTF-8 name"));
                    };
                    call_name = Some(String::from_utf8(b.clone()).map_err(|_| {
                        self.fault("test.submit map key 'call' must be a UTF-8 name")
                    })?);
                }
                "args" => {
                    call_args = match v {
                        Value::Nil => Vec::new(),
                        Value::Compo(c) if c.is_list() => c
                            .list_ref()
                            .map_err(|e| self.fault(&format!("test.submit: {e}")))?
                            .iter()
                            .cloned()
                            .collect(),
                        other => vec![other.clone()],
                    };
                }
                "by" => match v {
                    Value::Nil => {}
                    Value::Address(a) => {
                        let n = self.account_name_of_addr(a).map_err(|e| self.fault(&e))?;
                        env.by = Some(n);
                    }
                    _ => return Err(self.fault("test.submit map key 'by' must be an address")),
                },
                "gas" => match v {
                    Value::Nil => {}
                    Value::U8(n) => {
                        env.gas = Some(*n);
                    }
                    Value::U16(n) if *n <= u8::MAX as u16 => env.gas = Some(*n as u8),
                    Value::U32(n) if *n <= u8::MAX as u32 => env.gas = Some(*n as u8),
                    Value::U64(n) if *n <= u8::MAX as u64 => env.gas = Some(*n as u8),
                    Value::U128(n) if *n <= u8::MAX as u128 => env.gas = Some(*n as u8),
                    _ => {
                        return Err(self.fault(
                            "test.submit map key 'gas' must be an integer within the u8 ceiling",
                        ));
                    }
                },
                "fee" => match v {
                    Value::Nil => {}
                    other => {
                        let amt =
                            Self::arg_amount(std::slice::from_ref(other), 0, "test.submit fee")?;
                        env.fee = Some(amt);
                    }
                },
                "signers" => match v {
                    Value::Nil => {}
                    Value::Compo(c) if c.is_list() => {
                        let mut names = Vec::new();
                        let items = c
                            .list_ref()
                            .map_err(|e| self.fault(&format!("test.submit: {e}")))?;
                        for item in items.iter() {
                            let Value::Address(a) = item else {
                                return Err(self.fault(
                                    "test.submit map key 'signers' takes a list of addresses",
                                ));
                            };
                            let n = self.account_name_of_addr(a).map_err(|e| self.fault(&e))?;
                            names.push(n);
                        }
                        env.signers = names;
                    }
                    _ => {
                        return Err(
                            self.fault("test.submit map key 'signers' takes a list of addresses")
                        );
                    }
                },
                "message" => match v {
                    Value::Nil => {}
                    Value::Bytes(b) => {
                        if b.len() > self.guards.message_max {
                            return Err(self.fault(&format!(
                                "test.submit message size {} exceeds the cap {} (guard, not truncation)",
                                b.len(),
                                self.guards.message_max
                            )));
                        }
                        env.messages.push(b.clone());
                    }
                    _ => return Err(self.fault("test.submit map key 'message' must be bytes")),
                },
                "blob" => match v {
                    Value::Nil => {}
                    Value::Bytes(b) => {
                        if b.len() > self.guards.blob_max {
                            return Err(self.fault(&format!(
                                "test.submit blob size {} exceeds the cap {} (guard, not truncation)",
                                b.len(),
                                self.guards.blob_max
                            )));
                        }
                        env.blobs.push(b.clone());
                    }
                    _ => return Err(self.fault("test.submit map key 'blob' must be bytes")),
                },
                other => {
                    return Err(self.fault(&format!(
                        "test.submit map: unknown key '{other}' (allowed: call, args, by, gas, fee, \
                         signers, message, blob)"
                    )));
                }
            }
        }
        match call_name {
            Some(name) => self.submit_run_with(&name, call_args, &env),
            None => {
                let snap = self.mods.clone();
                self.mods = env;
                let r = self.submit_envelope_only();
                self.mods = snap;
                r
            }
        }
    }
}

impl Context for TestRtHost<'_> {
    fn services(&self) -> Arc<dyn ExecutionServices> {
        self.services.clone()
    }
    fn env(&self) -> &Env {
        // V1: height is always derived from the fork — no hand-written
        // assignments at advance / external_call / construction.
        let height = self.chain.height();
        let env_ptr = &self.env as *const Env as *mut Env;
        // SAFETY: TestRtHost uniquely owns `env`; Context::env is &self but
        // the VM only reads the Env during this host's call stack.
        unsafe {
            (*env_ptr).block.height = height;
        }
        &self.env
    }
    fn tx(&self) -> &dyn Transaction {
        &self.tx_stub
    }
    fn exec_from(&self) -> ExecFrom {
        self.exec_from
    }
    fn exec_from_set(&mut self, from: ExecFrom) {
        self.exec_from = from;
    }
    fn check_sign(&mut self, _adr: &Address) -> sys::Rerr {
        Ok(())
    }
    fn layer(&mut self) -> &mut dyn StateLayer {
        &mut self.layer
    }
    fn emit_log(&mut self, entry: LogEntry) {
        // Root-body `log(..)` output: the live print surface (§3.4.4 —
        // height() / log() route to the `--verbose` live face; the m0 UX
        // keeps them printed).
        if entry.topic == "vm-debug" {
            let text = String::from_utf8_lossy(&entry.data);
            let parts: Vec<&str> = text.split('\u{1f}').skip(1).collect();
            self.live_print(&format!("  [test] log {}", parts.join(" ")));
            return;
        }
        if entry.topic == "vm"
            && let Ok(log) = vm::VmLog::from_bytes(&entry.data)
        {
            let mut parts = vec![crate::simexec::value_text(&log.topic0)];
            for t in [&log.topic1, &log.topic2, &log.topic3] {
                if !matches!(t, Value::Nil) {
                    parts.push(crate::simexec::value_text(t));
                }
            }
            parts.push(crate::simexec::value_text(&log.data));
            self.live_print(&format!("  [test] log {}", parts.join(" ")));
        }
    }
    fn gas_remaining(&self) -> i64 {
        self.gas_left
    }
    fn gas_charge(&mut self, gas: i64) -> sys::Rerr {
        self.gas_left -= gas;
        if self.gas_left < 0 {
            return errf!(
                "sandbox budget exhausted (guard: {})",
                self.guards.gas_budget
            );
        }
        Ok(())
    }
    fn gas_rebate(&mut self, gas: i64) -> sys::Rerr {
        self.gas_left += gas;
        Ok(())
    }
    fn gas_initialize(&mut self, budget: i64) -> sys::Rerr {
        // The orchestration run is not a transaction: the sandbox budget is
        // the guard's, and a stray re-initialization must not lift it.
        let _ = budget;
        Ok(())
    }
    fn gas_refund(&mut self) -> sys::Rerr {
        Ok(())
    }
    fn snapshot_volatile(&self) -> Box<dyn std::any::Any> {
        Box::new((self.gas_left,))
    }
    fn restore_volatile(&mut self, snap: Box<dyn std::any::Any>) {
        if let Ok(gas) = snap.downcast::<(i64,)>() {
            self.gas_left = gas.0;
        }
    }
    fn action_call(&mut self, kind: u16, _body: Vec<u8>) -> sys::Ret<ActOut> {
        errf!("orchestration VM: action {kind:04x} has no chain side")
    }
    fn vm_take(&mut self) -> Option<Box<dyn Vm>> {
        self.vm.take()
    }
    fn vm_put(&mut self, vm: Box<dyn Vm>) {
        self.vm = Some(vm);
    }
    fn as_context_mut(&mut self) -> &mut dyn Context {
        self
    }
    fn tex_ledger(&self) -> &TexLedger {
        &self.tex
    }
    fn p2sh_set(&mut self, _addr: Address, _p2sh: Box<dyn P2sh>) -> sys::Rerr {
        Ok(())
    }
    fn vm_log_relaxed(&self) -> bool {
        self.debug_logs
    }
    fn set_vm_log_relaxed(&mut self, on: bool) {
        self.debug_logs = on;
    }

    // ---- the external-lib seam (§3.3.3, D-H2-1; REFACTOR §1.A.4) ----

    fn has_external_bindings(&self) -> bool {
        true
    }
    fn is_external_lib(&self, lib: u8) -> bool {
        lib == TEST_LIB_SLOT || lib == MAIN_LIB_SLOT
    }
    fn external_call(
        &mut self,
        lib: u8,
        selector: &[u8],
        _effect: u8,
        param: Box<dyn std::any::Any>,
    ) -> Ret<Box<dyn std::any::Any>> {
        // REFACTOR §1.A.4 — dispatch routes BY LIB SLOT: the test slot feeds
        // the hook table; the main slot reverse-looks the selector up in the
        // section's maincall set and submits through `submit_run`. The
        // routing is structural: a maincall named like a hook (`main.advance`
        // with a maincall `advance`) can never be shadowed by the hook table
        // and needs no reserved-word checks (§0.1).
        if lib != TEST_LIB_SLOT && lib != MAIN_LIB_SLOT {
            return errf!("external dispatch outside the test/main libs ({lib})");
        }
        // Guard: the dispatch cap counts every dispatch on either slot
        // (§3.4.8 — the transaction-count backstop).
        self.dispatch_count += 1;
        if self.dispatch_count > self.guards.dispatch_cap {
            return errf!(
                "orchestration dispatch cap exceeded ({} > {}; guard, not truncation)",
                self.dispatch_count,
                self.guards.dispatch_cap
            );
        }
        let selector: [u8; 4] = selector
            .try_into()
            .map_err(|_| sys::Error::fault("external selector width must be 4"))?;
        let param = *param
            .downcast::<Value>()
            .map_err(|_| sys::Error::fault("external param must be a vm Value"))?;
        // V1: height sync lives in Context::env() (derived from the fork).
        // --verbose live surface: the external call sequence (slot /
        // method+args / return), §3.4.7.
        let dbg_line = self.verbose.then(|| {
            let name = if lib == MAIN_LIB_SLOT {
                match self.maincall_of_selector(&selector) {
                    Some(n) => format!("main.{n}"),
                    None => format!("main.<0x{}>", hex::encode(selector)),
                }
            } else {
                format!("test.{}", self.hooks.name_of(&selector))
            };
            let args: Vec<String> = unpack_argv(param.clone())
                .iter()
                .map(crate::simexec::value_text)
                .collect();
            format!(
                "  [ext] #{} {name}({})",
                self.dispatch_count,
                args.join(", ")
            )
        });
        let ret = if lib == MAIN_LIB_SLOT {
            self.dispatch_main(&selector, param)?
        } else {
            self.dispatch(&selector, param)?
        };
        if let Some(line) = dbg_line {
            self.live_print(&format!("{} => {}", line, crate::simexec::value_text(&ret)));
        }
        Ok(Box::new(ret))
    }
}

// ---------------------------------------------------------------------------
// Value helpers
// ---------------------------------------------------------------------------

/// F9.2 / BTP T5: one log list as a single diagnostic line — the root-wide
/// `seen_logs` for the no-receipt miss, or the scoped receipt's logs for the
/// receipt-scoped miss.
fn render_log_list(logs: &[LogRecord], render_names: &[(String, Address)]) -> String {
    if logs.is_empty() {
        return "(no logs recorded in this root so far)".to_string();
    }
    logs.iter()
        .map(|log| {
            format!(
                "log {} {}",
                name_or_addr_merged(&log.emitter, render_names),
                log.parts.join(" ")
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// F9.2: candidate text forms of one `test.expect_log` pattern. Integer
/// patterns compare in decimal; bytes patterns are accepted BOTH as
/// readable text and as the lock-rendered `0x`-hex form (the lock keeps
/// bytes hex while `--verbose` renders printable text).
fn log_pattern_candidates(v: &Value) -> Option<Vec<String>> {
    let mut out = match v {
        Value::U8(n) => vec![n.to_string()],
        Value::U16(n) => vec![n.to_string()],
        Value::U32(n) => vec![n.to_string()],
        Value::U64(n) => vec![n.to_string()],
        Value::U128(n) => vec![n.to_string()],
        Value::Bytes(b) => vec![
            String::from_utf8_lossy(b).to_string(),
            format!("0x{}", hex::encode(b)),
        ],
        _ => return None,
    };
    out.sort();
    out.dedup();
    Some(out)
}

/// Test-only argv builder (the test suites hand a hook's argv through the
/// same Nil / 1 / tuple law `unpack_argv` unwraps). No production caller.
#[cfg(test)]
pub(super) fn pack_tuple(items: Vec<Value>) -> Value {
    use vm::TupleItem;
    match items.len() {
        0 => Value::Nil,
        1 => items.into_iter().next().unwrap(),
        _ => match TupleItem::new(items) {
            Ok(t) => Value::Tuple(t),
            Err(e) => panic!("hook tuple pack failed: {e:?}"),
        },
    }
}

/// TEXT-ONLY fallback anchor (pre-O4 behavior, kept unparsed by the
/// receipt's `code` key since O4 — plan §6 O4 "code now fed by structure"):
/// the integer carried by `require failed: <N>[uXX]`, parsed from the
/// normalized text; nil for every other receipt. O4's [`require_code_of`]
/// replaced it as the source (structure first, "the rest are nil" — no
/// text fallback there); this function survives as the documented old face
/// and the differential anchor for the top-level equivalence tests
/// (spec §2.6).
#[allow(dead_code)]
fn require_code_value(error: Option<&str>) -> Value {
    let Some(rest) = error.and_then(|t| t.strip_prefix("require failed: ")) else {
        return Value::Nil;
    };
    let digits: String = rest
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return Value::Nil;
    }
    match digits.parse::<u64>() {
        Ok(n) => Value::U64(n),
        Err(_) => match digits.parse::<u128>() {
            Ok(n) => Value::U128(n),
            Err(_) => Value::Nil,
        },
    }
}

/// O4 (plan §6 O4, spec §2.6): the STRUCTURAL `code` value (the receipt
/// map's `code` key since C7; the positional `r[2]` before it) — the
/// trap's require value fed straight from the receipt's exit observation.
/// Only a require
/// trap at the TOP LEVEL (depth 0) with an integer value yields the value
/// (at its native width — the DSL `==` compares uints by value across
/// widths, so `r[2] == 404` semantics are unchanged; the old text parse
/// rendered `U64`, the structural value keeps the trap's natural `U16`).
/// Everything else is nil: nested requires (depth > 0), Bytes values,
/// throws, non-require failures, receipts without an observation. NO text
/// fallback — the rule is "the rest are nil".
fn require_code_of(r: &Receipt) -> Value {
    if let Some(obs) = &r.exit_obs
        && let Some(trap) = &obs.trap
        && matches!(trap.kind, vm::diag::TrapKind::Require)
        && trap.depth == 0
        && let Some(v) = &trap.value
        && matches!(
            v,
            Value::U8(_) | Value::U16(_) | Value::U32(_) | Value::U64(_) | Value::U128(_)
        )
    {
        return v.clone();
    }
    Value::Nil
}

/// The receipt's status keys, in canonical order (CHANGES C7). This is the
/// receipt-history lookup order, the expanded-argv recognition order and
/// the map's insertion order (the map itself re-sorts by key bytes).
pub const RECEIPT_KEYS: [&str; 6] = [
    "ok",
    "error",
    "code",
    "gas_compute",
    "gas_resource",
    "gas_storage",
];

/// The canonical receipt items straight from a [`Receipt`] — the same six
/// values the receipt map carries under [`RECEIPT_KEYS`]. The receipt
/// history's lookup key (identical to the pre-C7 positional tuple's item
/// order: ok, error, require code, gas c/r/s).
pub fn receipt_items(r: &Receipt) -> Vec<Value> {
    vec![
        Value::Bool(r.ok),
        Value::Bytes(r.error.clone().map(|e| e.into_bytes()).unwrap_or_default()),
        require_code_of(r),
        Value::U64(r.gas_compute),
        Value::U64(r.gas_resource),
        Value::U64(r.gas_storage),
    ]
}

/// The six status items of a receipt VALUE (the C7 map shape), in
/// [`RECEIPT_KEYS`] order. `None` when the value is not a map carrying all
/// six keys (an ordinary map answers `None` — not a receipt).
pub fn receipt_map_items(v: &Value) -> Option<Vec<Value>> {
    let compo = v.compo_ref().ok()?;
    if !compo.is_map() {
        return None;
    }
    let map = compo.map_ref().ok()?;
    RECEIPT_KEYS
        .iter()
        .map(|k| map.get(k.as_bytes()).cloned())
        .collect()
}

/// The receipt as a MAP (CHANGES C7 — the positional six-tuple is retired,
/// and with it the `r[0]` subscript spellings): keys [`RECEIPT_KEYS`].
/// `code` is the STRUCTURAL require value since O4 (see [`require_code_of`])
/// — before O4 it was the text parse (`require_code_value`); `error` stays
/// the receipt text.
pub fn receipt_value(r: &Receipt) -> Value {
    receipt_map_value(receipt_items(r))
}

/// The deploy receipt (CHANGES C7): the status map plus the new contract's
/// address under the `address` key (the retired positional seventh item,
/// `r[6]`).
pub fn deploy_receipt_value(r: &Receipt, addr: Address) -> Value {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in RECEIPT_KEYS.iter().zip(receipt_items(r)) {
        map.insert(k.as_bytes().to_vec(), v);
    }
    map.insert(b"address".to_vec(), Value::Address(addr));
    match CompoItem::map(map) {
        Ok(c) => Value::Compo(c),
        Err(e) => panic!("receipt map pack failed: {e:?}"),
    }
}

/// Pack the canonical items into the receipt map value.
fn receipt_map_value(items: Vec<Value>) -> Value {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in RECEIPT_KEYS.iter().zip(items) {
        map.insert(k.as_bytes().to_vec(), v);
    }
    match CompoItem::map(map) {
        Ok(c) => Value::Compo(c),
        Err(e) => panic!("receipt map pack failed: {e:?}"),
    }
}

/// O4 (plan §4.8): the `fail_kind` text — instruction-level trap kind when
/// a trap exists (born at the production point, so nested failures surface
/// their true cause); `"return"` for a rejected non-zero return; `"other"`
/// for every other VM failure (OOG, arithmetic, decode faults — no trap,
/// no returned value).
fn fail_kind_text(obs: &vm::diag::ExitObservation) -> &'static str {
    match &obs.trap {
        Some(trap) => match trap.kind {
            vm::diag::TrapKind::Require => "require",
            vm::diag::TrapKind::Throw => "throw",
            vm::diag::TrapKind::Abort => "abort",
            vm::diag::TrapKind::Assert => "assert",
        },
        None if obs.returned.is_some() => "return",
        None => "other",
    }
}

/// The balance-setting amount text for `test.set_asset` (DEF-TESTRT-3): the
/// frozen track kept the DSL amount text verbatim, so whole-MEI values
/// render as the plain integer ("100" — the FT balance-step texts), and
/// anything finer as the canonical `value:unit` fin form. Same atom count
/// either way.
fn asset_amount_text(a: &Amount) -> String {
    match a.to_unit_u128_exact(field::UNIT_MEI) {
        Ok(mei) => mei.to_string(),
        Err(_) => a.to_fin_string(),
    }
}
