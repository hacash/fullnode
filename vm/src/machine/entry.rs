use std::any::Any;
use std::sync::Arc;

use base::{Context, ExecFrom, GasBuckets, IntentScope, with_exec_from};
use field::Address;
use sys::Ret;

use crate::diag::{DIAG_CODE_NONE, EntryHop, ExitKind};
use crate::frame::CallFrame;
use crate::rt::{AbstCall, CodeType, EntryKind, FnObj, FnSign, FrameBindings, ItrErr};
use crate::value::{ContractAddress, Value};

use super::{NativeVm, Runtime, VmHost, VmRequest};

impl NativeVm {
    pub fn new(height: u64, params: base::VmExecutionParams) -> Self {
        Self {
            runtime: Runtime::create(height, params),
            entries: Vec::new(),
            deadline: None,
            diag: Default::default(),
        }
    }

    pub fn height(&self) -> u64 {
        self.runtime.cfg_height()
    }

    fn push_entry(&mut self, kind: EntryKind, target: Option<Address>) -> Ret<()> {
        self.runtime.enter_reentry().map_err(sys::Error::from)?;
        self.entries.push(super::EntryFrame {
            kind,
            gas_base: self.runtime.gas_use(),
            call_base: kind.call_base(&self.runtime.warm.gas_extra),
            target,
        });
        Ok(())
    }

    fn pop_entry(&mut self) -> Ret<super::EntryFrame> {
        let entry = self
            .entries
            .pop()
            .ok_or_else(|| sys::Error::fault("vm entry stack empty"))?;
        self.runtime.leave_reentry().map_err(sys::Error::from)?;
        Ok(entry)
    }

    fn settle_entry_return_cost(
        &mut self,
        ctx: &mut dyn Context,
        entry: super::EntryFrame,
    ) -> Ret<GasBuckets> {
        let mut cost = self
            .runtime
            .gas_use()
            .checked_sub(entry.gas_base)
            .ok_or_else(|| {
                sys::Error::fault(format!(
                    "gas cost underflow: total={:?}, base={:?}",
                    self.runtime.gas_use(),
                    entry.gas_base
                ))
            })?;
        if entry.call_base > 0 {
            self.runtime
                .settle_compute_gas(ctx, entry.call_base)
                .map_err(sys::Error::from)?;
            cost.compute = cost.compute.saturating_add(entry.call_base);
        }
        if cost.total() <= 0 {
            return sys::errf!("{:?} gas cost invalid: {}", entry.kind, cost.total());
        }
        Ok(cost)
    }

    pub(super) fn run_entry(
        &mut self,
        ctx: &mut dyn Context,
        kind: EntryKind,
        target: Option<Address>,
        run: impl FnOnce(&mut Self, &mut dyn Context) -> Result<Value, ItrErr>,
    ) -> Ret<(GasBuckets, Value)> {
        let outermost = self.entries.is_empty();
        if outermost && self.diag.on() {
            // Outermost begin: drop any record left by a previous entry (plan §4.6).
            self.diag.scratch_reset();
        }
        self.push_entry(kind, target)?;
        // Match dev: every VM entry executes under `ExecFrom::Call` (observable by VM-hosted code).
        let exec_result = with_exec_from(ctx, ExecFrom::Call, |ctx| run(self, ctx));
        // The numeric error code lives on `ItrErr` only; `sys::Error` drops it into
        // the message text, so capture it before the conversion.
        let exec_err_code = exec_result.as_ref().err().map(|e| e.0 as u16);
        let result = exec_result.map_err(sys::Error::from);
        let entry = self.pop_entry()?;
        let settle = self.settle_entry_return_cost(ctx, entry);
        let settle_gas = settle.as_ref().ok().copied();
        let outcome = match (result, settle) {
            // Live `merge_xret_failure`: kind only upgrades. A revert mixed with a
            // settle fault becomes fault so AstSelect cannot capture the entry.
            (Err(exec_err), Err(settle_err)) => Err(exec_err.merge_upgrade(settle_err)),
            (Err(exec_err), _) => Err(exec_err),
            (Ok(_), Err(settle_err)) => Err(settle_err),
            (Ok(retv), Ok(cost)) => Ok((cost, retv)),
        };
        if let Err(final_err) = &outcome {
            // Failing entry end (any depth): the hop's own classification is the
            // error it reports — for nested failures this is the carrier code.
            let depth = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
            let exit_kind = ExitKind::of_sys(final_err.kind);
            self.diag_note_entry_failure(
                entry.kind,
                entry.target,
                exit_kind,
                exec_err_code.unwrap_or(DIAG_CODE_NONE),
                depth,
                outermost,
                None,
                settle_gas,
            );
        }
        outcome
    }

    pub(super) fn do_call(
        &mut self,
        ctx: &mut dyn Context,
        exec: crate::rt::ExecCtx,
        code: &FnObj,
        bindings: FrameBindings,
        sign: Option<FnSign>,
        param: Option<Value>,
    ) -> Result<Value, ItrErr> {
        let mut frame = CallFrame::new();
        let res = frame.start_call(self, ctx, exec, code, bindings, sign, param);
        if res.is_err() {
            // Diag capture (O2): stage the failing call tree's frames before
            // they are reclaimed; the hop push at this entry's failure end
            // takes them (Full level only — see diag_stage_call_frames).
            self.diag_stage_call_frames(&frame);
        }
        frame.reclaim(self);
        res
    }

    /// Diag (O2 / D13): stage the failing entry's call-tree frames, deepest first
    /// (plan §4.5). One level check; nothing below it at Off. Frame `code_id`
    /// hashes the frame's actually executing bytecode (`Frame.codes`, the
    /// compiled product for IR-typed code, plan §9); `pc` is the frame's
    /// execution cursor; `sign` is the frame's function selector (None for
    /// main / abst / p2sh / test root bodies).
    fn diag_stage_call_frames(&mut self, tree: &CallFrame) {
        if !self.diag.full() {
            return;
        }
        let sites = tree
            .frames
            .iter()
            .rev()
            .map(|f| crate::diag::FrameSite {
                contract: f
                    .bindings
                    .code_contract
                    .as_ref()
                    .map(ContractAddress::to_addr),
                code_id: sys::calculate_hash(f.codes.as_slice()),
                pc: u32::try_from(f.pc).unwrap_or(u32::MAX),
                sign: f.sign,
            })
            .collect();
        self.diag.stage_frames(sites);
    }

    /// Diag: a failing entry end (any depth). `code` is the hop's own numeric
    /// error code (`DIAG_CODE_NONE` when the failure is textual); `gas` is the
    /// settled bucket (`None` when settlement itself failed).
    pub(crate) fn diag_note_entry_failure(
        &mut self,
        entry: EntryKind,
        target: Option<Address>,
        exit_kind: ExitKind,
        code: u16,
        depth: u32,
        outermost: bool,
        returned: Option<Value>,
        gas: Option<GasBuckets>,
    ) {
        if !self.diag.on() {
            return;
        }
        let hop = EntryHop {
            depth,
            entry,
            contract: target,
            exit_kind,
            code,
            frames: Vec::new(),
        };
        self.diag.close_failed_entry(hop, outermost, returned, gas);
    }

    /// Diag: the zero-value rule rejected the entry's return value. The hop's
    /// classification is Revert with no numeric code; the original value is kept
    /// in `returned`. Frames are empty here: the call tree already unwound
    /// normally, so per the "successful entries capture nothing" principle the
    /// stack degrades to a missing field (I8).
    pub(crate) fn diag_note_rejected_return(
        &mut self,
        entry: EntryKind,
        target: Option<Address>,
        rv: &Value,
        gas: Option<GasBuckets>,
        outermost: bool,
    ) {
        if !self.diag.on() {
            return;
        }
        let depth = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        let hop = EntryHop {
            depth,
            entry,
            contract: target,
            exit_kind: ExitKind::Revert,
            code: DIAG_CODE_NONE,
            frames: Vec::new(),
        };
        self.diag
            .close_failed_entry(hop, outermost, Some(rv.clone()), gas);
    }

    fn main_call_raw(
        &mut self,
        ctx: &mut dyn Context,
        code_type: CodeType,
        codes: Arc<[u8]>,
    ) -> Result<Value, ItrErr> {
        let fnobj = FnObj::plain(code_type, codes, 0, None);
        let bindings = ctx.main_entry_bindings();
        let rv = self.do_call(
            ctx,
            EntryKind::Main.root_exec(),
            &fnobj,
            bindings,
            None,
            None,
        )?;
        rv.check_vm_boundary_retv()?;
        Ok(rv)
    }

    fn abst_call_raw(
        &mut self,
        ctx: &mut dyn Context,
        kind: AbstCall,
        contract_addr: crate::value::ContractAddress,
        intent_scope: IntentScope,
        param: Value,
    ) -> Result<Value, ItrErr> {
        let exec = EntryKind::Abst.root_exec();
        exec.ensure_call_depth(&self.runtime.warm.space_cap)?;
        param.check_vm_boundary_argv()?;
        param.check_boundary_value_cap(&self.runtime.warm.space_cap)?;
        param.check_container_cap(&self.runtime.warm.space_cap)?;
        let hit = self
            .runtime
            .resolve_abstfn(ctx, &contract_addr, kind)?
            .ok_or_else(|| {
                ItrErr::new(
                    crate::rt::ItrErrCode::CallNotExist,
                    &format!("abst call {:?} not found in {}", kind, contract_addr),
                )
            })?;
        let defer_auth = kind.can_register_defer().then_some(contract_addr);
        let old_defer_auth = self
            .runtime
            .volatile
            .deferred_registry
            .replace_defer_auth(defer_auth);
        // AbstCall is a 1-byte enum (#[repr(u8)]) with no 4-byte FnSign equivalent, so a hook root frame's sign is always None
        // (including Construct / Change / Append / Deferred / Permit* / Payable*; the test side falls back to code_id).
        let rv = self.do_call(
            ctx,
            exec,
            hit.fnobj.as_ref(),
            FrameBindings::contract(contract_addr, hit.owner, hit.lib_table)
                .with_intent_scope(intent_scope),
            None,
            Some(param),
        );
        self.runtime
            .volatile
            .deferred_registry
            .replace_defer_auth(old_defer_auth);
        rv
    }

    /// The zero-return success policy as a pure function (O0 pin, plan §8):
    /// `None` = zero value, the entry accepts the return; `Some(detail)` =
    /// the caller's entry must revert with `{err_msg} return error {detail}`.
    /// The text and the acceptance behavior are unchanged from the inline
    /// match that used to live in `check_vm_return_value`; this extraction
    /// only makes the policy unit-testable.
    pub(super) fn zero_return_reject_detail(rv: &Value) -> Option<String> {
        match rv {
            Value::Nil => None,
            Value::Bool(false) => None,
            Value::Bool(true) => Some("code 1".to_owned()),
            Value::U8(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U16(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U32(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U64(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U128(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::Bytes(buf) => (!crate::value::buf_is_empty_or_all_zero(buf))
                .then(|| format!("bytes 0x{}", hex::encode(buf))),
            Value::Address(addr) => (!crate::value::buf_is_empty_or_all_zero(addr.as_bytes()))
                .then(|| format!("address {}", addr.to_readable())),
            Value::Tuple(_) | Value::Compo(_) => Some(format!("object {}", rv.to_json())),
            Value::Handle(_) => Some("handle".to_owned()),
        }
    }

    pub(super) fn check_vm_return_value(rv: &Value, err_msg: &str) -> Ret<()> {
        rv.check_vm_boundary_retv().map_err(sys::Error::from)?;
        match Self::zero_return_reject_detail(rv) {
            None => Ok(()),
            Some(detail) => sys::revertf!("{} return error {}", err_msg, detail),
        }
    }

    fn run_main_entry_value(
        &mut self,
        ctx: &mut dyn Context,
        code_type: CodeType,
        codes: Arc<[u8]>,
    ) -> Ret<(GasBuckets, Value)> {
        self.run_entry(ctx, EntryKind::Main, None, move |vm, ctx| {
            vm.main_call_raw(ctx, code_type, codes)
        })
    }

    fn run_main_entry(
        &mut self,
        ctx: &mut dyn Context,
        code_type: CodeType,
        codes: Arc<[u8]>,
    ) -> Ret<(GasBuckets, Box<dyn Any>)> {
        let outermost = self.entries.is_empty();
        let (cost, rv) = self.run_main_entry_value(ctx, code_type, codes)?;
        if let Err(e) = Self::check_vm_return_value(&rv, "main call") {
            // Zero-return rejection exit: finalize the observation with the
            // original value before the textual error leaves the entry.
            self.diag_note_rejected_return(EntryKind::Main, None, &rv, Some(cost), outermost);
            return Err(e);
        }
        Ok((cost, Box::new(rv)))
    }

    fn run_sandbox_main_entry(
        &mut self,
        ctx: &mut dyn Context,
        code_type: CodeType,
        codes: Arc<[u8]>,
    ) -> Ret<(GasBuckets, Box<dyn Any>)> {
        let (cost, rv) = self.run_main_entry_value(ctx, code_type, codes)?;
        Ok((cost, Box::new(rv)))
    }

    pub(super) fn run_abst_entry(
        &mut self,
        ctx: &mut dyn Context,
        kind: AbstCall,
        contract_addr: crate::value::ContractAddress,
        intent_scope: IntentScope,
        param: Value,
    ) -> Ret<(GasBuckets, Box<dyn Any>)> {
        let label = format!("call {}.{:?}", contract_addr, kind);
        let target = contract_addr.to_addr();
        let outermost = self.entries.is_empty();
        let (cost, rv) = self.run_entry(ctx, EntryKind::Abst, Some(target), move |vm, ctx| {
            vm.abst_call_raw(ctx, kind, contract_addr, intent_scope, param)
        })?;
        if let Err(e) = Self::check_vm_return_value(&rv, &label) {
            self.diag_note_rejected_return(
                EntryKind::Abst,
                Some(target),
                &rv,
                Some(cost),
                outermost,
            );
            return Err(e);
        }
        Ok((cost, Box::new(rv)))
    }

    pub(super) fn run_request(
        &mut self,
        ctx: &mut dyn Context,
        req: VmRequest,
    ) -> Ret<(GasBuckets, Box<dyn Any>)> {
        match req {
            VmRequest::Main { code_type, codes } => self.run_main_entry(ctx, code_type, codes),
            VmRequest::SandboxMain { code_type, codes } => {
                self.run_sandbox_main_entry(ctx, code_type, codes)
            }
            VmRequest::Abst {
                kind,
                contract_addr,
                intent_scope,
                param,
            } => self.run_abst_entry(ctx, kind, contract_addr, intent_scope, param),
        }
    }
}

#[cfg(test)]
mod entry_semantics_tests {
    use super::*;
    use crate::machine::test_ctx::{STUB_VM_PARAMS, TestCtx};
    use crate::rt::{ItrErr, ItrErrCode};
    use base::ExecFrom;

    fn run_arithmetic_source(source: &str) -> Ret<Value> {
        let codes = crate::lang::lang_to_bytecode(source)?;
        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        vm.run_main_entry_value(&mut ctx, CodeType::Bytecode, codes.into())
            .map(|(_, value)| value)
    }

    /// D1① (WD1c): the interpreter face of the corpus differential body
    /// `rv64_differential::if_else_chain_and_conditional_writes`. A slot
    /// declared `0u64` and branch-overwritten with u8 literals holds a U8
    /// value at READ time (PUT stores the value untouched — no cast to the
    /// declaration), so `cls * 10` is computed at U8 (`arithmetic_args2`
    /// widens both sides to the common max width) and `out as bytes` emits
    /// ONE byte. The rv64 kernel joins the slot to u64 and emits EIGHT — a
    /// real divergence of the same class as the g12/WY 4 B-vs-8 B case, which
    /// is why the D1① compile reject stays (pinned in
    /// `ir::rv64::tests::mixed_width_reject_tests`).
    ///
    /// Both corpus-side fixes restore the 8-byte face on the interpreter too:
    /// the `(out as u64)` view cast (the form the corpus' own interp-checked
    /// oracle test already uses) and the one-slot-one-width migration
    /// (`cls = 1u64` ...).
    #[test]
    fn interp_narrow_put_view_of_a_declared_u64_slot_is_the_runtime_tag() {
        for (x, want) in [
            (0u8, 16u8),
            (9, 15),
            (10, 21),
            (49, 20),
            (50, 31),
            (199, 30),
            (200, 41),
            (255, 45),
        ] {
            let body = format!(
                "var x = {x}u8\n\
                 var cls = 0u64\n\
                 if x < 10 {{ cls = 1 }} else {{\n\
                     if x < 50 {{ cls = 2 }} else {{\n\
                         if x < 200 {{ cls = 3 }} else {{ cls = 4 }}\n\
                     }}\n\
                 }}\n\
                 var out = cls * 10\n\
                 if x % 2 == 0 {{ out += 1 }}\n\
                 if x % 3 == 0 {{ out += 5 }}\n\
                 return out as bytes"
            );
            assert_eq!(
                run_arithmetic_source(&body).unwrap(),
                Value::Bytes(vec![want]),
                "interp view of the narrow-PUT chain must be ONE byte (x = {x})"
            );
            // fix 1: the observed byte boundary is cast → 8 B face
            let cast = body.replace("return out as bytes", "return (out as u64) as bytes");
            assert_eq!(
                run_arithmetic_source(&cast).unwrap(),
                Value::Bytes((want as u64).to_be_bytes().to_vec()),
                "the `(out as u64)` view must restore the u64 face (x = {x})"
            );
            // fix 2: the same body with u64 branch writes → 8 B face
            let migrated = body
                .replace("cls = 1 }", "cls = 1u64 }")
                .replace("cls = 2 }", "cls = 2u64 }")
                .replace("cls = 3 }", "cls = 3u64 }")
                .replace("cls = 4 }", "cls = 4u64 }");
            assert_eq!(
                run_arithmetic_source(&migrated).unwrap(),
                Value::Bytes((want as u64).to_be_bytes().to_vec()),
                "one-slot-one-width migration must restore the u64 face (x = {x})"
            );
        }
    }

    #[test]
    fn regression_u64_mad_preserves_base_width_through_fin3() {
        for (source, expected) in [
            ("return u64_mad(1u64, 1u128, 1u128)", Value::U64(2)),
            ("return u64_mad(1u8, 1u16, 1u16)", Value::U8(2)),
            (
                "return u64_mad(18446744073709551615u128, 1u8, 1u8)",
                Value::U128(1u128 << 64),
            ),
        ] {
            assert_eq!(run_arithmetic_source(source).unwrap(), expected, "{source}");
        }
        for source in [
            "return u64_mad(200u8, 1u16, 100u16)",
            "return u64_mad(18446744073709551615u64, 1u128, 1u128)",
        ] {
            let error = run_arithmetic_source(source).unwrap_err();
            assert!(error.contains("Arithmetic"), "{source}: {error}");
        }
    }

    #[test]
    fn crypto_natives_execute_through_the_real_vm_entry() {
        let merkle_root = run_arithmetic_source("return merkle_root(0, 0, sha2(\"\"), \"\", 0)")
            .expect("merkle_root must execute through VM");
        assert!(matches!(merkle_root, Value::Bytes(ref bytes) if bytes.len() == 32));

        let multi_root =
            run_arithmetic_source("return merkle_multi_root(0, sha2(\"\"), \"\", \"\")")
                .expect("merkle_multi_root must execute through VM");
        assert_eq!(multi_root, merkle_root);

        let bitmap = run_arithmetic_source("return bitmap_find(\"\", 0, 0, 0, false)")
            .expect("bitmap_find must execute through VM");
        assert!(matches!(bitmap, Value::Tuple(_)));

        let p256 = run_arithmetic_source(
            "return p256_verify(sha2(\"\"), sha2(\"\") ++ sha2(\"\"), sha2(\"\") ++ sha2(\"\"))",
        )
        .expect("p256_verify must execute through VM");
        assert_eq!(p256, Value::Bool(false));

        let secp_error = run_arithmetic_source(
            "return secp256k1_recover(sha2(\"\"), sha2(\"\") ++ sha2(\"\"), 0)",
        )
        .expect_err("invalid secp256k1 signature must be rejected by VM");
        assert!(secp_error.to_string().contains("secp256k1_recover"));
    }

    /// C3 re-pin: literal shifts fold under the plan-C3 law. A fitting
    /// shift folds to the runtime-equal value at the joined width; a
    /// right shift past the width folds to 0 (the mathematical face)
    /// where the runtime checked shift faults; a left shift whose
    /// mathematical result outgrows the joined width is a compile error
    /// where the runtime truncates or faults. Width-pinned literals
    /// (`{max}u{bits}`) keep the joined-width face on every fold.
    #[test]
    fn regression_literal_shifts_match_runtime_width_and_errors() {
        for bits in [8u32, 16, 32, 64, 128] {
            let max = u128::MAX >> (128 - bits);
            for shift in [0, 1, bits - 1] {
                for op in ["<<", ">>"] {
                    let literal = format!("return {max}u{bits} {op} {shift}u{bits}");
                    if op == "<<" && shift > 0 {
                        // C3: the mathematical result leaves the joined
                        // width — compile error, even though the runtime
                        // face would silently truncate.
                        let err = run_arithmetic_source(&literal).unwrap_err().to_string();
                        assert!(
                            err.contains("does not fit") || err.contains("exceeds u128"),
                            "{literal}: {err}"
                        );
                        continue;
                    }
                    let runtime = format!("var x = {max}u{bits} return x {op} {shift}u{bits}");
                    assert_eq!(
                        run_arithmetic_source(&literal).map_err(|e| e.to_string()),
                        run_arithmetic_source(&runtime).map_err(|e| e.to_string()),
                        "{literal}",
                    );
                }
            }
            let zero = match bits {
                8 => Value::U8(0),
                16 => Value::U16(0),
                32 => Value::U32(0),
                64 => Value::U64(0),
                _ => Value::U128(0),
            };
            for shift in [bits, bits + 1] {
                // `>>` past the width folds to zero (the mathematical
                // face, typed so the joined width survives); the runtime
                // checked shift faults Arithmetic there.
                let literal = format!("return {max}u{bits} >> {shift}u{bits}");
                assert_eq!(run_arithmetic_source(&literal).unwrap(), zero, "{literal}");
                let runtime = format!("var x = {max}u{bits} return x >> {shift}u{bits}");
                let err = run_arithmetic_source(&runtime).unwrap_err().to_string();
                assert!(err.contains("Arithmetic"), "{runtime}: {err}");
                // `<<` past the width (or past u128) is a compile error.
                let literal = format!("return {max}u{bits} << {shift}u{bits}");
                let err = run_arithmetic_source(&literal).unwrap_err().to_string();
                assert!(
                    err.contains("does not fit") || err.contains("exceeds u128"),
                    "{literal}: {err}"
                );
            }
        }
        assert_eq!(
            run_arithmetic_source("return 255u8 << 1u16").unwrap(),
            Value::U16(510),
        );
        assert_eq!(
            run_arithmetic_source("var x = 255u8 return (256 >> 1) + x").unwrap(),
            Value::U16(383),
        );
        // C3 re-pin (was Ok(U8(254)), the runtime truncate face): the
        // typed literal shift that outgrows u8 is a compile error now.
        let err = run_arithmetic_source("return 255u8 << 1u8")
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not fit 'u8'"), "{err}");
    }

    /// C3 re-pin: the untyped literal fold keeps the operand width floor
    /// (`300 - 50` stays u16 — it never narrows below the operands) and
    /// widens only when the result outgrows it; that face matches the
    /// runtime var face below. The typed face has no widen: `255u8 +
    /// 1u8` overflows the joined u8 and is a compile error now (it used
    /// to widen to u16).
    #[test]
    fn regression_literal_arithmetic_keeps_operand_width() {
        let pairs = [
            (
                "return (300 - 50) << 1",
                "var a = 300\nvar b = 50\nvar s = 1\nreturn (a - b) << s",
            ),
            ("return 400 / 3", "var a = 400\nvar b = 3\nreturn a / b"),
            ("return 300 & 15", "var a = 300\nvar b = 15\nreturn a & b"),
            ("return 300 - 300", "var a = 300\nvar b = 300\nreturn a - b"),
        ];
        for (literal, runtime) in pairs {
            assert_eq!(
                run_arithmetic_source(literal).unwrap(),
                run_arithmetic_source(runtime).unwrap(),
                "{literal}",
            );
        }
        assert_eq!(
            run_arithmetic_source("return (300 - 50) << 1").unwrap(),
            Value::U16(500)
        );
        assert_eq!(
            run_arithmetic_source("return 400 / 3").unwrap(),
            Value::U16(133)
        );
        let err = run_arithmetic_source("return 255u8 + 1u8")
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not fit 'u8'"), "{err}");
        assert!(
            run_arithmetic_source("var x = 255u8\nreturn x + 1u8")
                .unwrap_err()
                .contains("Arithmetic")
        );
    }

    /// Dev entry semantics: every VM entry executes under `ExecFrom::Call`
    /// (as in dev's `with_exec_from(ctx, Call, ..)`), and the caller's exec_from is restored afterwards.
    #[test]
    fn run_entry_executes_under_exec_from_call_and_restores() {
        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        assert_eq!(ctx.exec_from(), ExecFrom::Top);
        let (_, rv) = vm
            .run_entry(&mut ctx, EntryKind::Main, None, |vm, ctx| {
                assert_eq!(ctx.exec_from(), ExecFrom::Call);
                vm.runtime.settle_compute_gas(ctx, 5).unwrap();
                Ok(Value::Nil)
            })
            .unwrap();
        assert!(rv.is_nil());
        assert_eq!(ctx.exec_from(), ExecFrom::Top);
    }

    #[test]
    fn run_entry_restores_exec_from_on_error() {
        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        let err = vm
            .run_entry(&mut ctx, EntryKind::Main, None, |vm, ctx| {
                assert_eq!(ctx.exec_from(), ExecFrom::Call);
                vm.runtime.settle_compute_gas(ctx, 5).unwrap();
                Err(ItrErr::new(ItrErrCode::ThrowAbort, "boom"))
            })
            .unwrap_err();
        assert!(err.to_string().contains("boom"), "{err}");
        assert_eq!(ctx.exec_from(), ExecFrom::Top);
    }

    /// Nested entries (contract-to-contract / transfer recursion) keep
    /// `ExecFrom::Call` at every level and unwind back to the caller's value.
    #[test]
    fn nested_entries_keep_exec_from_call_and_restore_outer() {
        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        vm.run_entry(&mut ctx, EntryKind::Main, None, |vm, ctx| {
            assert_eq!(ctx.exec_from(), ExecFrom::Call);
            let inner = vm.run_entry(ctx, EntryKind::Abst, None, |vm, ctx| {
                assert_eq!(ctx.exec_from(), ExecFrom::Call);
                vm.runtime.settle_compute_gas(ctx, 5).unwrap();
                Ok(Value::Nil)
            });
            assert!(inner.is_ok());
            vm.runtime.settle_compute_gas(ctx, 5).unwrap();
            Ok(Value::Nil)
        })
        .unwrap();
        assert_eq!(ctx.exec_from(), ExecFrom::Top);
    }

    /// Live `merge_xret_failure`: execute revert + settle fault → whole entry is fault
    /// (settle primary). AstSelect must not capture this combination.
    #[test]
    fn run_entry_revert_plus_settle_fault_upgrades_to_fault() {
        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        ctx.gas = 10;
        let err = vm
            .run_entry(&mut ctx, EntryKind::Main, None, |_vm, _ctx| {
                Err(ItrErr::new(ItrErrCode::ActCallRevert, "biz fail"))
            })
            .unwrap_err();
        assert!(
            err.is_fault(),
            "revert+settle-fault must upgrade to fault: {err}"
        );
        assert!(
            !err.is_revert(),
            "AstSelect must not capture this entry: {err}"
        );
        assert!(
            err.contains("out of gas") || err.contains("OutOfGas") || err.contains("gas"),
            "settle should be the primary error: {err}"
        );
        assert!(
            err.contains("biz fail"),
            "exec revert must remain in the message: {err}"
        );
    }

    #[test]
    fn run_entry_revert_alone_stays_revert() {
        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        let err = vm
            .run_entry(&mut ctx, EntryKind::Main, None, |vm, ctx| {
                vm.runtime.settle_compute_gas(ctx, 5).unwrap();
                Err(ItrErr::new(ItrErrCode::ActCallRevert, "biz fail"))
            })
            .unwrap_err();
        assert!(
            err.is_revert(),
            "execute revert with successful settle stays revert: {err}"
        );
        assert!(err.contains("biz fail"), "{err}");
    }

    #[test]
    fn run_entry_fault_plus_settle_fault_stays_fault() {
        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        ctx.gas = 10;
        let err = vm
            .run_entry(&mut ctx, EntryKind::Main, None, |_vm, _ctx| {
                Err(ItrErr::new(ItrErrCode::ThrowAbort, "boom"))
            })
            .unwrap_err();
        assert!(err.is_fault(), "{err}");
        assert!(!err.is_revert(), "{err}");
        assert!(err.contains("boom"), "{err}");
    }

    #[test]
    fn memory_init_executes_in_edit_only_and_prices_the_new_key() {
        use std::sync::Arc;

        use crate::frame::IntentScopeState;
        use crate::interpreter::execute_code_in_frame;
        use crate::rt::{
            Bytecode, CallExit, EffectMode, ExecCtx, FrameBindings, GasExtra, GasTable, ItrErrCode,
            NativeCtl,
        };
        use crate::value::Value;
        use field::Address;

        let mut raw = [0u8; 21];
        raw[0] = Address::VERSION_CONTRACT;
        raw[20] = 7;
        let who = Address::from(raw);

        fn run(
            vm: &mut NativeVm,
            ctx: &mut TestCtx,
            who: Address,
            effect: EffectMode,
            source: &str,
        ) -> Result<(CallExit, Value, i64), ItrErr> {
            let codes = crate::lang::lang_to_bytecode(source).expect(source);
            let cap = vm.runtime.warm.space_cap.clone();
            let mut ops = vm.runtime.stack_allocat();
            ops.reset(cap.stack_slot);
            let mut locals = vm.runtime.stack_allocat();
            locals.reset(cap.local_slot);
            let mut heap = vm.runtime.heap_allocat();
            heap.reset(cap.heap_segment);
            let mut bindings = FrameBindings::root(who, Arc::from([]));
            let mut intent = IntentScopeState::default();
            let mut pc = 0usize;
            let before = ctx.gas;
            let exit = execute_code_in_frame(
                &mut pc,
                &codes,
                ExecCtx::new(EntryKind::Main, effect, 1),
                &mut ops,
                &mut locals,
                &mut heap,
                &mut bindings,
                &mut intent,
                &who,
                &who,
                vm,
                ctx,
            );
            let spent = before - ctx.gas;
            let top = ops.pop().unwrap_or(Value::Nil);
            vm.runtime.stack_reclaim(ops);
            vm.runtime.stack_reclaim(locals);
            vm.runtime.heap_reclaim(heap);
            exit.map(|e| (e, top, spent))
        }

        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        let g = GasExtra::new(0, &STUB_VM_PARAMS);

        let (exit, v, insert_spent) = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::Edit,
            "return memory_init(0)",
        )
        .unwrap();
        assert!(matches!(exit, CallExit::Return));
        assert_eq!(v, Value::Bool(true));

        let (exit, v, hit_spent) = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::Edit,
            "return memory_init(0)",
        )
        .unwrap();
        assert!(matches!(exit, CallExit::Return));
        assert_eq!(v, Value::Bool(false));
        assert_eq!(
            insert_spent - hit_spent,
            g.memory_key_cost + g.stack_write(Value::Bool(true).val_size())
        );

        let codes = crate::lang::lang_to_bytecode("return memory_init(0)").unwrap();
        let table = GasTable::new(1);
        let mut compute = 0i64;
        let mut i = 0usize;
        while i < codes.len() {
            let op = codes[i];
            let meta = Bytecode::try_from_u8(op).unwrap().metadata();
            compute += table.gas(op);
            i += 1 + meta.param as usize;
        }
        let klen = Value::U8(0)
            .extract_key_bytes_with_error_code(ItrErrCode::MemoryError)
            .unwrap()
            .len();
        let hit_resource = NativeCtl::memory_init.gas_of()
            + g.stack_write(klen)
            + g.nt_bytes(Value::Bool(false).val_size());
        assert_eq!(hit_spent, compute + hit_resource);

        let (_, got, _) = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::Edit,
            "return memory_get(0)",
        )
        .unwrap();
        assert_eq!(got, Value::Bool(true));

        let (_, v, _) = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::Edit,
            "memory_put(2, false)\nreturn memory_init(2)",
        )
        .unwrap();
        assert_eq!(v, Value::Bool(false));
        let (_, got, _) = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::Edit,
            "return memory_get(2)",
        )
        .unwrap();
        assert_eq!(got, Value::Bool(false));

        let (_, v, _) = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::Edit,
            "memory_put(0, nil)\nreturn memory_init(0)",
        )
        .unwrap();
        assert_eq!(v, Value::Bool(true));

        let err = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::Pure,
            "return memory_init(9)",
        )
        .unwrap_err();
        assert_eq!(err.0, ItrErrCode::InstDisabled);
        let err = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::View,
            "return memory_init(8)",
        )
        .unwrap_err();
        assert_eq!(err.0, ItrErrCode::InstDisabled);
        let (_, got, _) = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::View,
            "return memory_get(9)",
        )
        .unwrap();
        assert!(got.is_nil());
        let (_, got, _) = run(
            &mut vm,
            &mut ctx,
            who,
            EffectMode::View,
            "return memory_get(8)",
        )
        .unwrap();
        assert!(got.is_nil());
    }

    #[test]
    fn require_evaluates_error_first_and_rejects_non_scalar_error_values() {
        // Same lightweight harness as the memory_init test: a Main frame over
        // lang_to_bytecode output — no deployed contract needed. Pure mode also
        // pins that `require` performs no host effects.
        use std::sync::Arc;

        use crate::frame::IntentScopeState;
        use crate::interpreter::execute_code_in_frame;
        use crate::rt::{Bytecode, CallExit, EffectMode, ExecCtx, FrameBindings, GasTable};
        use crate::value::Value;
        use field::Address;

        let mut raw = [0u8; 21];
        raw[0] = Address::VERSION_CONTRACT;
        raw[20] = 9;
        let who = Address::from(raw);

        fn run(
            vm: &mut NativeVm,
            ctx: &mut TestCtx,
            who: Address,
            source: &str,
        ) -> Result<(CallExit, Value, i64), ItrErr> {
            let codes = crate::lang::lang_to_bytecode(source).expect(source);
            let cap = vm.runtime.warm.space_cap.clone();
            let mut ops = vm.runtime.stack_allocat();
            ops.reset(cap.stack_slot);
            let mut locals = vm.runtime.stack_allocat();
            locals.reset(cap.local_slot);
            let mut heap = vm.runtime.heap_allocat();
            heap.reset(cap.heap_segment);
            let mut bindings = FrameBindings::root(who, Arc::from([]));
            let mut intent = IntentScopeState::default();
            let mut pc = 0usize;
            let before = ctx.gas;
            let exit = execute_code_in_frame(
                &mut pc,
                &codes,
                ExecCtx::new(EntryKind::Main, EffectMode::Pure, 1),
                &mut ops,
                &mut locals,
                &mut heap,
                &mut bindings,
                &mut intent,
                &who,
                &who,
                vm,
                ctx,
            );
            let spent = before - ctx.gas;
            let top = ops.pop().unwrap_or(Value::Nil);
            vm.runtime.stack_reclaim(ops);
            vm.runtime.stack_reclaim(locals);
            vm.runtime.heap_reclaim(heap);
            exit.map(|e| (e, top, spent))
        }

        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();

        // True condition: the statement is a no-op and execution continues.
        let (exit, _, spent) = run(
            &mut vm,
            &mut ctx,
            who,
            "require \"denied\", 1 == 1\nreturn 7",
        )
        .unwrap();
        assert!(matches!(exit, CallExit::Return));
        assert!(spent > 0);

        // False condition: fatal user abort carrying a serializable scalar.
        let err = run(&mut vm, &mut ctx, who, "require \"denied\", 1 == 2").unwrap_err();
        assert_eq!(err.0, ItrErrCode::UserAbort, "{err}");
        assert!(err.1.contains("denied"), "{err}");
        let external: sys::Error = err.into();
        assert!(external.is_fault(), "{external}");
        for source in ["require 0, false", "require true, false"] {
            let err = run(&mut vm, &mut ctx, who, source).unwrap_err();
            assert_eq!(err.0, ItrErrCode::UserAbort, "{source}: {err}");
            assert!(err.1.starts_with("require failed: "), "{source}: {err}");
        }

        for source in [
            "require [1, 2], false",
            "require [1, 2], true",
            "require nil, false",
            "require nil, true",
            "throw [1, 2]",
            "throw nil",
        ] {
            let err = run(&mut vm, &mut ctx, who, source).unwrap_err();
            assert_eq!(err.0, ItrErrCode::CastBeValueFail, "{source}: {err}");
        }
        let (exit, value, _) = run(&mut vm, &mut ctx, who, "throw 0").unwrap();
        assert!(matches!(exit, CallExit::Throw));
        assert_eq!(value, Value::U8(0));

        // The error expression is evaluated even when the condition is
        // true. (C3 re-pin: `1 / 0` is now a compile error — constant
        // zero divisors never reach bytes — so the runtime fault rides a
        // variable divisor instead.)
        let err = run(&mut vm, &mut ctx, who, "var z = 0\nrequire (1 / z), true").unwrap_err();
        assert_ne!(err.0, ItrErrCode::UserAbort, "{err}");

        let table = GasTable::new(1);
        let mut gas_ctx = TestCtx::new();
        let (_, _, baseline) = run(&mut vm, &mut gas_ctx, who, "return 7").unwrap();
        let (_, _, with_req) =
            run(&mut vm, &mut gas_ctx, who, "require 0, true\nreturn 7").unwrap();
        assert_eq!(
            with_req - baseline,
            table.gas(Bytecode::P0 as u8)
                + table.gas(Bytecode::PTRUE as u8)
                + table.gas(Bytecode::REQ as u8),
        );
        let before_failure = gas_ctx.gas;
        let err = run(&mut vm, &mut gas_ctx, who, "require 0, false").unwrap_err();
        assert_eq!(err.0, ItrErrCode::UserAbort);
        assert_eq!(
            before_failure - gas_ctx.gas,
            table.gas(Bytecode::P0 as u8)
                + table.gas(Bytecode::PFALSE as u8)
                + table.gas(Bytecode::REQ as u8),
        );

        // Pure compute: identical runs spend identical gas (no native resources).
        let mut ctx2 = TestCtx::new();
        let (_, _, spent2) = run(
            &mut vm,
            &mut ctx2,
            who,
            "require \"denied\", 1 == 1\nreturn 7",
        )
        .unwrap();
        assert_eq!(spent, spent2);
    }

    fn verified(source: &str) -> Vec<u8> {
        let codes =
            crate::lang::lang_to_bytecode(source).unwrap_or_else(|e| panic!("{source}: {e}"));
        crate::rt::verify_bytecodes(&codes).unwrap_or_else(|e| panic!("{source}\nverify: {e}"));
        codes
    }

    fn jmp_count(codes: &[u8]) -> usize {
        let mut i = 0;
        let mut n = 0;
        while i < codes.len() {
            let inst = crate::rt::Bytecode::try_from_u8(codes[i]).unwrap();
            if inst == crate::rt::Bytecode::JMPSL {
                n += 1;
            }
            let mut step = 1 + inst.metadata().param as usize;
            if inst == crate::rt::Bytecode::PBUF {
                step += codes[i + 1] as usize;
            } else if inst == crate::rt::Bytecode::PBUFL {
                let len = u16::from_be_bytes([codes[i + 1], codes[i + 2]]) as usize;
                step += len;
            }
            i += step;
        }
        n
    }

    #[test]
    fn else_exit_drops_dead_jump_and_keeps_both_results() {
        let both_true = "if true { return 1 } else { return 2 }";
        let both_false = "if false { return 1 } else { return 2 }";
        assert_eq!(jmp_count(&verified(both_true)), 0);
        assert_eq!(run_arithmetic_source(both_true).unwrap(), Value::U8(1));
        assert_eq!(run_arithmetic_source(both_false).unwrap(), Value::U8(2));

        let else_only = "if true { } else { return 7 }\nreturn 5";
        assert_eq!(jmp_count(&verified(else_only)), 0);
        assert_eq!(run_arithmetic_source(else_only).unwrap(), Value::U8(5));

        let then_only = "if false { return 4 } else { }\nreturn 6";
        assert_eq!(jmp_count(&verified(then_only)), 1);
        assert_eq!(run_arithmetic_source(then_only).unwrap(), Value::U8(6));

        let nested = "if false { return 1 } else { if true { return 2 } else { return 3 } }";
        assert_eq!(jmp_count(&verified(nested)), 0);
        assert_eq!(run_arithmetic_source(nested).unwrap(), Value::U8(2));

        let codecall = "lib C = 1\nif true { return 1 } else { codecall C.probe }";
        assert_eq!(jmp_count(&verified(codecall)), 0);
        assert_eq!(run_arithmetic_source(codecall).unwrap(), Value::U8(1));
    }

    #[test]
    fn loop_if_relocates_break_continue_when_else_returns() {
        let source = r#"
            var s = 0
            var i = 0
            while i < 10 {
                i = i + 1
                if i < 4 {
                    if i > 1 {
                        if i < 3 { continue } else { s = s + i }
                    } else {
                        s = s + i
                    }
                } else {
                    return s
                }
            }
            return 99
        "#;
        verified(source);
        assert_eq!(run_arithmetic_source(source).unwrap(), Value::U8(4));
    }

    /// Else returns, so the skip-then `JMPSL` is omitted. `break` sits in the
    /// then branch; a `then_br_start` that still counts that jump lands on the
    /// loop-back `JMPSL` and the loop exits via `return 9` instead of `3`.
    #[test]
    fn loop_if_break_in_then_when_else_returns() {
        let source = r#"
            var n = 0
            while n < 10 {
                n = n + 1
                if n < 4 {
                    if n > 2 { break } else { }
                } else {
                    return 9
                }
            }
            return n
        "#;
        verified(source);
        assert_eq!(run_arithmetic_source(source).unwrap(), Value::U8(3));
    }

    /********** ITEMSET / BUFSET / ITEMCAT (docs.loc/fitsh-rv64-opcode.md task 4) **********/

    /// Same lightweight Main-frame harness as the memory_init test, with the
    /// machine height as a parameter (upgrade-window tests below).
    fn fitsh_opcode_run(
        height: u64,
        source: &str,
    ) -> Result<(crate::rt::CallExit, Value, i64), ItrErr> {
        use std::sync::Arc;

        use crate::frame::IntentScopeState;
        use crate::interpreter::execute_code_in_frame;
        use crate::rt::{EffectMode, ExecCtx, FrameBindings};
        use field::Address;

        let mut raw = [0u8; 21];
        raw[0] = Address::VERSION_CONTRACT;
        raw[20] = 3;
        let who = Address::from(raw);

        let mut vm = NativeVm::new(height, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        let codes = crate::lang::lang_to_bytecode(source).expect(source);
        let cap = vm.runtime.warm.space_cap.clone();
        let mut ops = vm.runtime.stack_allocat();
        ops.reset(cap.stack_slot);
        let mut locals = vm.runtime.stack_allocat();
        locals.reset(cap.local_slot);
        let mut heap = vm.runtime.heap_allocat();
        heap.reset(cap.heap_segment);
        let mut bindings = FrameBindings::root(who, Arc::from([]));
        let mut intent = IntentScopeState::default();
        let mut pc = 0usize;
        let before = ctx.gas;
        let exit = execute_code_in_frame(
            &mut pc,
            &codes,
            ExecCtx::new(EntryKind::Main, EffectMode::Edit, 1),
            &mut ops,
            &mut locals,
            &mut heap,
            &mut bindings,
            &mut intent,
            &who,
            &who,
            &mut vm,
            &mut ctx,
        );
        let spent = before - ctx.gas;
        let top = ops.pop().unwrap_or(Value::Nil);
        vm.runtime.stack_reclaim(ops);
        vm.runtime.stack_reclaim(locals);
        vm.runtime.heap_reclaim(heap);
        exit.map(|e| (e, top, spent))
    }

    #[test]
    fn itemset_error_order_and_writes() {
        // Check order: 83 -> 76 -> list 72/85, map 73/85.
        // Bytes receiver: CompoOpNotMatch 83, and it fires before the tuple
        // value's CastBeValueFail 76 (receiver shape is checked first).
        for source in [
            "var b = 0x0102\nb[0] = 9",
            "var b = 0x0102\nb[0] = tuple { 1, 2 }",
        ] {
            let err = fitsh_opcode_run(1, source).unwrap_err();
            assert_eq!(err.0, ItrErrCode::CompoOpNotMatch, "{source}: {err}");
        }
        // check_scalar 76 fires before the map key extract: a tuple / sub-list
        // value is a value-shape failure even when the key itself is illegal.
        for source in [
            "var m = map {1: 2}\nm[1] = tuple { 1, 2 }",
            "var m = map {1: 2}\nm[1] = [3]",
            "var m = map {1: 2}\nm[nil] = tuple { 1, 2 }",
        ] {
            let err = fitsh_opcode_run(1, source).unwrap_err();
            assert_eq!(err.0, ItrErrCode::CastBeValueFail, "{source}: {err}");
        }
        // Existing key: replace in place, length unchanged. Missing key is 85
        // (no insert). Illegal key is CastBeKeyFail 73.
        let (_, v, _) = fitsh_opcode_run(1, "var m = map {1: 2}\nm[1] = 9\nreturn m[1]").unwrap();
        assert_eq!(v, Value::U8(9));
        let (_, v, _) =
            fitsh_opcode_run(1, "var m = map {1: 2}\nm[1] = 9\nreturn length(m)").unwrap();
        assert_eq!(v, Value::U32(1));
        let err = fitsh_opcode_run(1, "var m = map {1: 2}\nm[3] = 9").unwrap_err();
        assert_eq!(err.0, ItrErrCode::CompoNoFindItem, "{err}");
        let err = fitsh_opcode_run(1, "var m = map {1: 2}\nm[nil] = 9").unwrap_err();
        assert_eq!(err.0, ItrErrCode::CastBeKeyFail, "{err}");
        // check_scalar 76 (tuple / sub-list value) fires before the index's 72.
        for source in [
            "var l = [1, 2]\nl[nil] = tuple { 1, 2 }",
            "var l = [1, 2]\nl[nil] = [3]",
        ] {
            let err = fitsh_opcode_run(1, source).unwrap_err();
            assert_eq!(err.0, ItrErrCode::CastBeValueFail, "{source}: {err}");
        }
        // Index CastParamFail 72 (Nil, or >= 2^32) fires before the range check.
        for source in [
            "var l = [1, 2]\nl[nil] = 9",
            "var l = [1, 2]\nl[4294967296u64] = 9",
        ] {
            let err = fitsh_opcode_run(1, source).unwrap_err();
            assert_eq!(err.0, ItrErrCode::CastParamFail, "{source}: {err}");
        }
        // idx >= len (including idx == len) is CompoNoFindItem 85: no growth.
        for source in ["var l = [1, 2]\nl[2] = 9", "var l = [1, 2]\nl[7] = 9"] {
            let err = fitsh_opcode_run(1, source).unwrap_err();
            assert_eq!(err.0, ItrErrCode::CompoNoFindItem, "{source}: {err}");
        }
        // The write replaces one item: neighbours and the length do not move.
        let (_, v, _) = fitsh_opcode_run(1, "var l = [1, 2, 3]\nl[1] = 9\nreturn l[0]").unwrap();
        assert_eq!(v, Value::U8(1));
        let (_, v, _) = fitsh_opcode_run(1, "var l = [1, 2, 3]\nl[1] = 9\nreturn l[2]").unwrap();
        assert_eq!(v, Value::U8(3));
        let (_, v, _) =
            fitsh_opcode_run(1, "var l = [1, 2, 3]\nl[1] = 9\nreturn length(l)").unwrap();
        assert_eq!(v, Value::U32(3));
        let (_, v, _) = fitsh_opcode_run(1, "var l = [1, 2, 3]\nl[1] = 9\nreturn l[1]").unwrap();
        assert_eq!(v, Value::U8(9));
        // Nested write l[i][j] = v: a compo cannot hold a list (check_scalar),
        // so the inner receiver rides a tuple; when the inner get yields a
        // non-list (bytes here) the receiver rule gives 83.
        let (_, v, _) = fitsh_opcode_run(
            1,
            "var t = tuple { [1, 2], 0 }\nt[0][1] = 9\nreturn t[0][1]",
        )
        .unwrap();
        assert_eq!(v, Value::U8(9));
        let err = fitsh_opcode_run(1, "var l = [0x0102]\nl[0][1] = 9").unwrap_err();
        assert_eq!(
            err.0,
            ItrErrCode::CompoOpNotMatch,
            "inner bytes receiver: {err}"
        );
        // Nil / bool / address values are writable scalars.
        let (exit, v, _) = fitsh_opcode_run(1, "var l = [1]\nl[0] = nil\nreturn l[0]").unwrap();
        assert!(matches!(exit, crate::rt::CallExit::Return));
        assert!(v.is_nil());
        let (_, v, _) = fitsh_opcode_run(1, "var l = [1]\nl[0] = true\nreturn l[0]").unwrap();
        assert_eq!(v, Value::Bool(true));
        use field::Address;
        let mut raw = [0u8; 21];
        raw[0] = Address::VERSION_CONTRACT;
        raw[20] = 5;
        let addr = Address::from(raw);
        let (_, v, _) = fitsh_opcode_run(
            1,
            &format!("var l = [1]\nl[0] = {}\nreturn l[0]", addr.to_readable()),
        )
        .unwrap();
        assert_eq!(v, Value::Address(addr));
    }

    #[test]
    fn bufset_writes_and_error_order() {
        // BUFSET mutates the receiver's own Vec on the stack: the expression
        // result is the written buffer (a local's copy keeps the old bytes,
        // covered below). u8 writes exactly one byte.
        let (_, v, _) = fitsh_opcode_run(1, "return buf_set(0x01020304, 1, 0xff)").unwrap();
        assert_eq!(v, Value::Bytes(vec![0x01, 0xff, 0x03, 0x04]));
        // u64 writes its 8 canonical big-endian bytes.
        let (_, v, _) = fitsh_opcode_run(
            1,
            &format!(
                "return buf_set(0x{}, 0, {}u64)",
                "00".repeat(16),
                0x0706050403020100u64
            ),
        )
        .unwrap();
        assert_eq!(
            v,
            Value::Bytes(vec![
                0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0
            ])
        );
        // bool writes its single canonical byte.
        let (_, v, _) = fitsh_opcode_run(1, "return buf_set(0x0000, 1, true)").unwrap();
        assert_eq!(v, Value::Bytes(vec![0x00, 0x01]));
        // Nil source is BytesHandle 91 and is checked before the start's 72.
        for source in [
            "var b = 0x0102\nbuf_set(b, nil, nil)",
            "var b = 0x0102\nbuf_set(b, 65536u64, nil)",
        ] {
            let err = fitsh_opcode_run(1, source).unwrap_err();
            assert_eq!(err.0, ItrErrCode::BytesHandle, "{source}: {err}");
        }
        // Start past u16 is CastParamFail 72; a non-bytes receiver is 91.
        let err = fitsh_opcode_run(1, "var b = 0x0102\nbuf_set(b, 65536u64, 0xff)").unwrap_err();
        assert_eq!(err.0, ItrErrCode::CastParamFail, "{err}");
        let err = fitsh_opcode_run(1, "var l = [1]\nbuf_set(l, 0, 0xff)").unwrap_err();
        assert_eq!(err.0, ItrErrCode::BytesHandle, "{err}");
        // start + source length == buffer length is legal; past it is StackError 42.
        let (_, v, _) = fitsh_opcode_run(1, "return buf_set(0x01020304, 2, 0xaabb)").unwrap();
        assert_eq!(v, Value::Bytes(vec![0x01, 0x02, 0xaa, 0xbb]));
        let err = fitsh_opcode_run(1, "return buf_set(0x01020304, 3, 0xaabb)").unwrap_err();
        assert_eq!(err.0, ItrErrCode::StackError, "{err}");
        // The length never changes.
        let (_, v, _) =
            fitsh_opcode_run(1, "var b = buf_set(0x01020304, 1, 0xff)\nreturn size(b)").unwrap();
        assert_eq!(v, Value::U16(4));
        // Other slots keep their old copy: the interpreter's byte string is
        // the one Vec, and `var c = <bytes>` holds an independent copy.
        let (_, v, _) = fitsh_opcode_run(
            1,
            "var c = 0x01020304\nvar b = buf_set(c, 0, 0xffff)\nreturn c",
        )
        .unwrap();
        assert_eq!(v, Value::Bytes(vec![0x01, 0x02, 0x03, 0x04]));
    }

    #[test]
    fn itemcat_concat_and_errors() {
        // Non-list receiver is 83; a map is 80.
        let err = fitsh_opcode_run(1, "var b = 0x0102\nreturn item_concat(b)").unwrap_err();
        assert_eq!(err.0, ItrErrCode::CompoOpNotMatch, "{err}");
        let err = fitsh_opcode_run(1, "var m = map {1: 2}\nreturn item_concat(m)").unwrap_err();
        assert_eq!(err.0, ItrErrCode::CompoOpInvalid, "{err}");
        // u8 and bytes mix equals each element's extract_bytes in order.
        let (_, v, _) = fitsh_opcode_run(1, "var l = [1, \"ab\"]\nreturn item_concat(l)").unwrap();
        let mut want = Value::U8(1).extract_bytes().unwrap();
        want.extend_from_slice(b"ab");
        assert_eq!(v, Value::Bytes(want));
        // u64 contributes 8 bytes; bool contributes its 1 canonical byte.
        let (_, v, _) = fitsh_opcode_run(1, "var l = [1u64]\nreturn item_concat(l)").unwrap();
        assert_eq!(v, Value::Bytes(Value::U64(1).extract_bytes().unwrap()));
        let (_, v, _) =
            fitsh_opcode_run(1, "var l = [true, false]\nreturn item_concat(l)").unwrap();
        assert_eq!(v, Value::Bytes(vec![1, 0]));
        // A Nil element is BytesHandle 91.
        let err = fitsh_opcode_run(1, "var l = [1, nil]\nreturn item_concat(l)").unwrap_err();
        assert_eq!(err.0, ItrErrCode::BytesHandle, "{err}");
        // An empty list yields empty bytes.
        let (_, v, _) = fitsh_opcode_run(1, "var l = []\nreturn item_concat(l)").unwrap();
        assert_eq!(v, Value::Bytes(vec![]));
        // Exactly value_size (1280) bytes in one element is the legal boundary.
        let source = format!("var l = [0x{}]\nreturn item_concat(l)", "11".repeat(1280));
        let (_, v, _) = fitsh_opcode_run(1, &source).unwrap();
        match v {
            Value::Bytes(bytes) => {
                assert_eq!(bytes.len(), 1280);
                assert!(bytes.iter().all(|b| *b == 0x11));
            }
            other => panic!("expected 1280 bytes, got {other:?}"),
        }
        // Past value_size (1280) is OutOfValueSize 39.
        let source = format!(
            "var l = [0x{}, 0x01]\nreturn item_concat(l)",
            "11".repeat(1280)
        );
        let err = fitsh_opcode_run(1, &source).unwrap_err();
        assert_eq!(err.0, ItrErrCode::OutOfValueSize, "{err}");
    }

    /// The three opcodes run below the window and from its end; inside
    /// `[FITSH_OPCODES_DISABLE_FROM_HEIGHT, FITSH_OPCODES_DISABLE_UNTIL_HEIGHT)`
    /// every dispatch is refused with InstDisabled (an upgrade-window
    /// refusal, not an opcode semantic). Every probed height derives from
    /// the base constants (`base::runtime::upgrade`), so a window move in
    /// `upgrade.rs` updates this test without touching it.
    #[test]
    fn fitsh_opcodes_refuse_only_inside_the_upgrade_window() {
        use base::runtime::{
            FITSH_OPCODES_DISABLE_FROM_HEIGHT, FITSH_OPCODES_DISABLE_UNTIL_HEIGHT,
        };
        // One height in the middle of the window (kept inside for any real
        // window width): (FROM + UNTIL) / 2.
        let mid = FITSH_OPCODES_DISABLE_FROM_HEIGHT
            + (FITSH_OPCODES_DISABLE_UNTIL_HEIGHT - FITSH_OPCODES_DISABLE_FROM_HEIGHT) / 2;
        for source in [
            "var l = [1, 2]\nl[1] = 9\nreturn l[1]",
            "var b = 0x01020304\nbuf_set(b, 1, 0xff)\nreturn b",
            "var l = [1, \"ab\"]\nreturn item_concat(l)",
        ] {
            // Outside the window: below it (1 and FROM - 1) and from its end
            // (UNTIL, far future).
            for height in [
                1u64,
                FITSH_OPCODES_DISABLE_FROM_HEIGHT - 1,
                FITSH_OPCODES_DISABLE_UNTIL_HEIGHT,
                9_999_999,
            ] {
                let ran: Result<(crate::rt::CallExit, Value, i64), ItrErr> =
                    fitsh_opcode_run(height, source);
                assert!(ran.is_ok(), "height {height} {source}: {:?}", ran.err());
            }
            // Inside the window: first height, second height, midpoint, and
            // the last refused height (UNTIL - 1).
            for height in [
                FITSH_OPCODES_DISABLE_FROM_HEIGHT,
                FITSH_OPCODES_DISABLE_FROM_HEIGHT + 1,
                mid,
                FITSH_OPCODES_DISABLE_UNTIL_HEIGHT - 1,
            ] {
                let err = fitsh_opcode_run(height, source).unwrap_err();
                assert_eq!(
                    err.0,
                    ItrErrCode::InstDisabled,
                    "height {height} {source}: {err}"
                );
            }
        }
    }

    /// ITEMSET spends exactly what INSERT spends on the same list:
    /// compo_items_edit(len) + compo_bytes(value), no key byte fee.
    #[test]
    fn itemset_gas_matches_insert_on_a_list() {
        let set = "var l = [1, 2, 3]\nitem_set(l, 1, 9)\nreturn l[1]";
        let ins = "var l = [1, 2, 3]\ninsert(l, 1, 9)\nreturn l[1]";
        let (_, _, set_spent) = fitsh_opcode_run(1, set).unwrap();
        let (_, _, ins_spent) = fitsh_opcode_run(1, ins).unwrap();
        assert_eq!(
            set_spent, ins_spent,
            "ITEMSET must bill like INSERT on a list"
        );
    }

    /// ITEMCAT on success bills the list-read component plus CAT's stack_op on
    /// the result. Compare each `return item_concat(l)` against `return l` on
    /// the same list: the only difference is ITEMCAT, so the delta is exactly
    /// `gas(ITEMCAT) + compo_items_read(len) + stack_op(result_len)`. The two
    /// lists produce the same 5 output bytes but hold 1 vs 5 items.
    #[test]
    fn itemcat_gas_charges_the_list_read_component() {
        use crate::rt::{Bytecode, GasExtra, GasTable};

        let base = GasTable::new(1);
        let extra = GasExtra::new(1, &STUB_VM_PARAMS);
        let spent = |source: &str| fitsh_opcode_run(1, source).unwrap().2;

        let one = "var l = [0x0102030405]\n";
        let five = "var l = [1u8, 2u8, 3u8, 4u8, 5u8]\n";
        let one_delta =
            spent(&format!("{one}return item_concat(l)")) - spent(&format!("{one}return l"));
        let five_delta =
            spent(&format!("{five}return item_concat(l)")) - spent(&format!("{five}return l"));

        assert_eq!(
            extra.compo_items_read(5),
            2,
            "guard: 5 items are two read units"
        );
        assert_eq!(
            one_delta,
            base.gas(Bytecode::ITEMCAT as u8) + extra.compo_items_read(1) + extra.stack_op(5),
            "one-element list must bill base + read(1) + stack_op(5)"
        );
        assert_eq!(
            five_delta,
            base.gas(Bytecode::ITEMCAT as u8) + extra.compo_items_read(5) + extra.stack_op(5),
            "five-element list must bill base + read(5) + stack_op(5)"
        );
        assert!(
            five_delta > one_delta,
            "same 5 output bytes, but the longer list must cost more read gas"
        );
    }

    /// F2: a plain ITEMSET used as a ternary (CHOOSE) condition is parenthesized
    /// by the decompiler and recompiles exactly. ITEMSET returns the container
    /// (F10), so the condition fails the bool cast with CastFail 71. Compound
    /// item assignment is a statement (no return value), so using it as a
    /// condition or operand is a compile error instead — see
    /// `compound_item_assignment_is_a_statement`.
    #[test]
    fn itemset_condition_decompiles_with_parentheses() {
        let source = "var l = [1, 2]\nreturn item_set(l, 0, 9) ? 10 : 20";
        let codes = crate::lang::lang_to_bytecode(source).expect(source);
        let (ircode, smap) = crate::lang::lang_to_ircode_with_sourcemap(source).expect(source);
        let printed = crate::lang::format_ircode_to_lang(&ircode, Some(&smap)).expect(source);
        assert!(
            printed.contains("(l[0] = 9) ?"),
            "{source} => decompiled condition must be parenthesized: {printed}"
        );
        let recompiled =
            crate::lang::lang_to_bytecode(&printed).unwrap_or_else(|e| panic!("{printed}: {e}"));
        assert_eq!(
            recompiled, codes,
            "{source} => decompile/recompile changed the bytecode:\n{printed}"
        );
        let original_err = fitsh_opcode_run(1, source).unwrap_err();
        let recompiled_err = fitsh_opcode_run(1, &printed).unwrap_err();
        assert_eq!(
            original_err.0,
            ItrErrCode::CastFail,
            "{source}: {original_err}"
        );
        assert_eq!(
            original_err.0, recompiled_err.0,
            "{source} => original and recompiled must fail alike: {recompiled_err}"
        );
    }

    /// Compound item assignment is a statement like the local `x += v` (`XOP`
    /// leaves no value): it yields nothing, so expression contexts reject it at
    /// compile time rather than returning the receiver container at runtime.
    #[test]
    fn compound_item_assignment_is_a_statement() {
        for source in [
            "var l = [1, 2]\nreturn l[0] += 1",
            "var l = [1, 2]\nreturn (l[0] += 1) ? 10 : 20",
            "var l = [1, 2]\nreturn (l[0] += 1) + 2",
            "var l = [1, 2]\nvar x = (l[0] += 5)",
        ] {
            assert!(
                crate::lang::lang_to_bytecode(source).is_err(),
                "{source}: compound item assignment must not be usable as a value"
            );
        }
        // The local compound form is rejected the same way (XOP has no retval).
        assert!(crate::lang::lang_to_bytecode("var x = 1\nreturn x += 1").is_err());
        // As a statement it still compiles, mutates, and round-trips.
        let ok = "var l = [1, 2]\nl[0] += 5\nreturn l[0]";
        let (_, v, _) = fitsh_opcode_run(1, ok).unwrap();
        assert_eq!(v, Value::U8(6));
    }

    /// F6: compound item assignment is stack-only and RHS-first. The RHS may
    /// rebind the receiver or mutate the element; receiver and index are read
    /// only after the RHS has run.
    #[test]
    fn compound_item_assignment_is_rhs_first() {
        // The RHS rebinds `l` to a fresh list: the old list is untouched...
        let (_, v, _) = fitsh_opcode_run(
            1,
            "var l = [1]\nvar old = l\nl[0] += { l = [2]; 5 }\nreturn old[0]",
        )
        .unwrap();
        assert_eq!(v, Value::U8(1));
        // ...and the fresh list is the receiver that gets written.
        let (_, v, _) = fitsh_opcode_run(
            1,
            "var l = [1]\nvar old = l\nl[0] += { l = [2]; 5 }\nreturn l[0]",
        )
        .unwrap();
        assert_eq!(v, Value::U8(7));
        // The RHS mutates the element: the element read happens after it.
        let (_, v, _) =
            fitsh_opcode_run(1, "var l = [1]\nl[0] += { l[0] = 10; 5 }\nreturn l[0]").unwrap();
        assert_eq!(v, Value::U8(15));
        // The index is evaluated after the RHS: the RHS sets i=0, then the
        // index expression sets i=1.
        let (_, v, _) = fitsh_opcode_run(
            1,
            "var l = [10, 20]\nvar i = 0\nl[{ i = 1; 0 }] += { i = 0; 5 }\nreturn i",
        )
        .unwrap();
        assert_eq!(v, Value::U8(1));
        let (_, v, _) = fitsh_opcode_run(
            1,
            "var l = [10, 20]\nvar i = 0\nl[{ i = 1; 0 }] += { i = 0; 5 }\nreturn l[0]",
        )
        .unwrap();
        assert_eq!(v, Value::U8(15));
    }

    /// F8: above slot 63 the local compound fallback is still RHS-first, uses
    /// raw GET/SWAP/op/PUT (no XOP), decompiles to `x += ...`, and recompiles
    /// byte-for-byte.
    #[test]
    fn compound_local_assignment_above_slot_63_is_rhs_first() {
        let prefix: String = (0..64).map(|i| format!("var v{i} = 0\n")).collect();
        let source = format!("{prefix}var x = 1\nx += {{ x = 2; 5 }}\nreturn x");
        let codes = crate::lang::lang_to_bytecode(&source).unwrap();
        assert!(
            codes.windows(6).any(|w| w
                == [
                    crate::rt::Bytecode::GET as u8,
                    64,
                    crate::rt::Bytecode::SWAP as u8,
                    crate::rt::Bytecode::ADD as u8,
                    crate::rt::Bytecode::PUT as u8,
                    64,
                ]),
            "slot 64 must use raw GET/SWAP/ADD/PUT: {codes:02x?}"
        );
        let (_, v, _) = fitsh_opcode_run(1, &source).unwrap();
        assert_eq!(v, Value::U8(7));

        // Same result below slot 64 through XOP.
        let low = "var x = 1\nx += { x = 2; 5 }\nreturn x";
        let (_, v, _) = fitsh_opcode_run(1, low).unwrap();
        assert_eq!(v, Value::U8(7));

        let (ircode, smap) = crate::lang::lang_to_ircode_with_sourcemap(&source).unwrap();
        let printed = crate::lang::format_ircode_to_lang(&ircode, Some(&smap)).unwrap();
        assert!(
            printed.contains("x += "),
            "decompile lost the high-slot compound assignment: {printed}"
        );
        let recompiled =
            crate::lang::lang_to_bytecode(&printed).unwrap_or_else(|e| panic!("{printed}\n{e}"));
        assert_eq!(
            recompiled, codes,
            "high-slot compound assignment must roundtrip:\n{printed}"
        );
    }

    /// F6 no-hidden-slot budget: 100 `l[0] += 1` statements compile (no
    /// per-statement spill slots) and all increments take effect.
    #[test]
    fn compound_item_assignment_has_no_hidden_slot_budget() {
        let mut source = String::from("var l = [0]\n");
        for _ in 0..100 {
            source.push_str("l[0] += 1\n");
        }
        source.push_str("return l[0]");
        let (_, v, _) = fitsh_opcode_run(1, &source).unwrap();
        assert_eq!(v, Value::U8(100));
    }

    /// F10: ITEMSET / INSERT / APPEND return the receiver container, so a
    /// second alias observes later writes to it.
    #[test]
    fn insert_append_and_item_set_return_the_receiver_container() {
        for source in [
            "var l = [1, 2]\nvar x = item_set(l, 0, 9)\nx[1] = 7\nreturn l[1]",
            "var l = [1, 2]\nvar x = insert(l, 0, 9)\nx[1] = 7\nreturn l[1]",
            "var l = [1, 2]\nvar x = append(l, 3)\nx[1] = 7\nreturn l[1]",
        ] {
            let (_, v, _) = fitsh_opcode_run(1, source).unwrap();
            assert_eq!(v, Value::U8(7), "{source}");
        }
    }

    /// F9: `item_get(...)` is an ITEMGET target, so plain and compound
    /// assignment through the call form work like `l[i]`.
    #[test]
    fn item_get_call_form_is_an_assignment_target() {
        let (_, v, _) =
            fitsh_opcode_run(1, "var l = [1, 2]\nitem_get(l, 0) = 9\nreturn l[0]").unwrap();
        assert_eq!(v, Value::U8(9));
        let (_, v, _) =
            fitsh_opcode_run(1, "var l = [1, 2]\nitem_get(l, 0) += 1\nreturn l[0]").unwrap();
        assert_eq!(v, Value::U8(2));
    }

    /// F7: arithmetic follows the interpreter's existing local ADD/XOP rule.
    /// Mixed uint widths widen to the wider width and succeed; non-uint values
    /// fail CastFail 71; same-width overflow is Arithmetic 90.
    #[test]
    fn compound_arithmetic_matches_local_width_and_cast_rules() {
        let (_, v, _) = fitsh_opcode_run(1, "var l = [1u8]\nl[0] += 2u16\nreturn l[0]").unwrap();
        assert_eq!(v, Value::U16(3));
        let (_, v, _) = fitsh_opcode_run(1, "var x = 1u8\nx += 2u16\nreturn x").unwrap();
        assert_eq!(v, Value::U16(3));
        for source in [
            "var l = [1u8]\nl[0] += true\nreturn l[0]",
            "var x = 1u8\nx += true\nreturn x",
        ] {
            let err = fitsh_opcode_run(1, source).unwrap_err();
            assert_eq!(err.0, ItrErrCode::CastFail, "{source}: {err}");
        }
        let err = fitsh_opcode_run(1, "var l = [250u8]\nl[0] += 10u8").unwrap_err();
        assert_eq!(err.0, ItrErrCode::Arithmetic, "{err}");
        let err = fitsh_opcode_run(1, "var x = 250u8\nx += 10u8\nreturn x").unwrap_err();
        assert_eq!(err.0, ItrErrCode::Arithmetic, "{err}");
    }

    /// `+= -= *= /=` on an ITEMGET target reuse the arithmetic opcodes the
    /// locals path uses, so results (and failures) match `XOP` semantics.
    #[test]
    fn compound_item_assignment_matches_local_arithmetic() {
        let (_, v, _) =
            fitsh_opcode_run(1, "var l = [10, 20]\nvar i = 1\nl[i] += 5\nreturn l[1]").unwrap();
        assert_eq!(v, Value::U8(25));
        let (_, v, _) = fitsh_opcode_run(1, "var l = [10, 20]\nl[1] -= 5\nreturn l[1]").unwrap();
        assert_eq!(v, Value::U8(15));
        let (_, v, _) = fitsh_opcode_run(1, "var l = [10, 20]\nl[1] *= 2\nreturn l[1]").unwrap();
        assert_eq!(v, Value::U8(40));
        let (_, v, _) = fitsh_opcode_run(1, "var l = [10, 20]\nl[1] /= 2\nreturn l[1]").unwrap();
        assert_eq!(v, Value::U8(10));
        // Nested target (the inner list rides a tuple: compos cannot nest).
        let (_, v, _) = fitsh_opcode_run(
            1,
            "var t = tuple { [1, 2], 0 }\nt[0][1] += 7\nreturn t[0][1]",
        )
        .unwrap();
        assert_eq!(v, Value::U8(9));
        // Same-width overflow is the interpreter's Arithmetic failure; the
        // parser does not pre-restrict operand types.
        let err = fitsh_opcode_run(1, "var l = [250u8]\nl[0] += 10u8").unwrap_err();
        assert_eq!(err.0, ItrErrCode::Arithmetic, "{err}");
        // The stack-only form survives a decompile roundtrip byte-for-byte.
        let source = "var l = [10, 20]\nvar i = 1\nl[i] += 5\nreturn l[1]";
        let codes = crate::lang::lang_to_bytecode(source).unwrap();
        let ircode = crate::lang::lang_to_ircode(source).unwrap();
        let printed = crate::lang::format_ircode_to_lang(&ircode, None).unwrap();
        let recompiled = crate::lang::lang_to_bytecode(&printed).unwrap();
        assert_eq!(
            recompiled, codes,
            "compound item assignment must survive a decompile roundtrip:\n{printed}"
        );
    }

    // -------------------------------------------------------------------
    // §function-body-ending (B3) end-to-end: a call body compiled under the shared
    // `end` completion rule (no synthesized `return nil`, no compile-time
    // return prohibition) runs through the consensus Main entry — whose
    // zero-return check accepts the END-produced Nil — and SandboxMain
    // terminates cleanly; a hand-written non-zero return is rejected by the
    // entry, never by the compiler.
    // -------------------------------------------------------------------

    fn compile_call_body(source: &str) -> Vec<u8> {
        let (tokens, spans) = crate::lang::Tokenizer::new(source.as_bytes())
            .parse_with_spans()
            .expect("tokenize");
        crate::fitshc::call_body::compile_call_body(&tokens, &spans, &[], &[], Some("c.fitsh"))
            .expect("compile call body")
    }

    fn run_main_codes(codes: Vec<u8>) -> Ret<Value> {
        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        vm.run_request(
            &mut ctx,
            VmRequest::Main {
                code_type: CodeType::Bytecode,
                codes: codes.into(),
            },
        )
        .map(|(_, boxed)| {
            *boxed
                .downcast::<Value>()
                .expect("main entry returns a Value")
        })
    }

    fn run_sandbox_codes(codes: Vec<u8>) -> Ret<Value> {
        let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
        let mut ctx = TestCtx::new();
        vm.run_request(
            &mut ctx,
            VmRequest::SandboxMain {
                code_type: CodeType::Bytecode,
                codes: codes.into(),
            },
        )
        .map(|(_, boxed)| *boxed.downcast::<Value>().expect("sandbox returns a Value"))
    }

    #[test]
    fn end_terminated_call_body_passes_the_main_entry_zero_return_check() {
        use crate::rt::Bytecode as B;
        // Plain body: single-byte END tail (was PNIL+RET).
        let codes = compile_call_body("log('a', 1)");
        assert_eq!(*codes.last().unwrap(), B::END as u8);
        let rv = run_main_codes(codes).expect("END tail returns Nil — accepted");
        assert!(rv.is_nil(), "END must settle Nil, got {rv:?}");

        // Hand-written `return nil` keeps the explicit PNIL+RET tail.
        let codes = compile_call_body("return nil");
        assert_eq!(*codes.last().unwrap(), B::RET as u8);
        let rv = run_main_codes(codes).expect("nil return accepted");
        assert!(rv.is_nil());

        // SandboxMain (test roots) with an END tail terminates cleanly.
        let codes = compile_call_body("log(\"sandbox\", 1)");
        let rv = run_sandbox_codes(codes).expect("sandbox END tail terminates cleanly");
        assert!(rv.is_nil());
    }

    #[test]
    fn nonzero_hand_written_return_is_rejected_by_the_chain_entry_only() {
        // The compiler accepts `return 5`; the consensus Main entry rejects it.
        let codes = compile_call_body("return 5");
        let err = run_main_codes(codes).unwrap_err();
        assert!(err.is_revert(), "{err}");
        assert_eq!(err.as_str(), "main call return error code 5");

        // The same payload on SandboxMain (a test root) succeeds untouched.
        let codes = compile_call_body("return 5");
        let rv = run_sandbox_codes(codes).expect("sandbox accepts any return");
        assert_eq!(rv, Value::U8(5));
    }
}
