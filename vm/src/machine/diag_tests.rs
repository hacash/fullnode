//! Exit-observation diagnostics (plan `docs.loc/HVM-EXIT-OBSERVATION-PLAN.md` §6 O1/O2,
//! orchestration decisions D13/D14): per-instance diag level (`Off | Full`), the four trap
//! production sites, outermost finalization, consuming read, entry chain, call frames with
//! `FrameSite.sign`, and the two-level behavioral differential (I6).
//!
//! `diag_` prefix keeps the names disjoint from the `characterization_`/`pin_` suites.

#![cfg(test)]
#![cfg(feature = "execute")]

use base::{GasBuckets, TransferAsset, TransferRouting, Vm, VmDiagLevel, VmEntry};
use field::Address;

use crate::contract::{ContractAbstCall, ContractSto};
use crate::diag::{DIAG_CODE_NONE, ExitKind, ExitObservation, TrapKind};
use crate::machine::test_ctx::{STUB_VM_PARAMS, TestCtx};
use crate::machine::{NativeVm, VmRequest};
use crate::rt::{AbstCall, Bytecode, CodePkg, CodeStuff, CodeType, EntryKind, ItrErrCode};
use crate::state::VMState;
use crate::value::{ContractAddress, Value};
use sys::Ret;

// ================================ helpers ================================

fn scriptmh_addr(tag: u8) -> Address {
    let mut raw = [0u8; Address::SIZE];
    raw[0] = Address::VERSION_SCRIPTMH;
    raw[20] = tag;
    Address::from(raw)
}

fn contract_addr(tag: u8) -> ContractAddress {
    let mut raw = [0u8; Address::SIZE];
    raw[0] = Address::VERSION_CONTRACT;
    raw[20] = tag;
    ContractAddress::must(raw)
}

fn plain_addr(tag: u8) -> Address {
    let mut raw = [0u8; Address::SIZE];
    raw[0] = Address::VERSION_PRIVAKEY;
    raw[20] = tag;
    Address::from(raw)
}

fn diag_vm(level: VmDiagLevel) -> NativeVm {
    let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
    Vm::set_diag_level(&mut vm, level);
    vm
}

fn take_obs(vm: &mut NativeVm) -> Option<ExitObservation> {
    Vm::take_exit_observation(vm)
        .and_then(|any| any.downcast::<ExitObservation>().ok().map(|boxed| *boxed))
}

/// Run one full Main entry (with the zero-return check) through the real
/// `Vm::call` seam, so the diag level interacts with the production path.
fn run_main(vm: &mut NativeVm, ctx: &mut TestCtx, source: &str) -> Ret<(GasBuckets, Value)> {
    let codes: std::sync::Arc<[u8]> = crate::lang::lang_to_bytecode(source).expect(source).into();
    vm.call(
        ctx,
        VmEntry::Raw(Box::new(VmRequest::Main {
            code_type: CodeType::Bytecode,
            codes,
        })),
    )
    .map(|(gas, any)| {
        let value = *any
            .downcast::<Value>()
            .expect("main entry must return a vm Value");
        (gas, value)
    })
}

/// Install a contract carrying a single hand-assembled abst hook.
fn install_abst_contract(ctx: &mut TestCtx, addr: &ContractAddress, sign: AbstCall, body: Vec<u8>) {
    let mut sto = ContractSto::default();
    let mut abst = ContractAbstCall::default();
    abst.sign = field::Fixed1::from([sign as u8]);
    abst.code_stuff = CodeStuff::try_from(CodePkg {
        conf: CodeType::Bytecode as u8,
        data: body,
    })
    .expect("abst body packages into code stuff");
    sto.abstcalls.push(abst).expect("abst list has room");
    let mut st = VMState::wrap(&mut ctx.layer);
    st.contract_set(addr, &sto);
    st.contract_edition_set(addr, &sto.calc_edition());
}

/// `require 404u16, false` as raw bytecode: PU16 404, PFALSE, REQ.
fn require_404_body() -> Vec<u8> {
    vec![
        Bytecode::PU16 as u8,
        0x01,
        0x94,
        Bytecode::PFALSE as u8,
        Bytecode::REQ as u8,
    ]
}

/// Byte-position scan for one opcode, skipping instruction params like the
/// interpreter does (test-side mirror of `jmp_count` in `entry`).
fn find_opcode(codes: &[u8], want: Bytecode) -> Option<usize> {
    let mut i = 0usize;
    while i < codes.len() {
        let inst = Bytecode::try_from_u8(codes[i]).ok()?;
        if inst == want {
            return Some(i);
        }
        let mut step = 1 + inst.metadata().param as usize;
        if inst == Bytecode::PBUF {
            step += codes.get(i + 1).copied().unwrap_or(0) as usize;
        } else if inst == Bytecode::PBUFL {
            let len = u16::from_be_bytes([
                codes.get(i + 1).copied().unwrap_or(0),
                codes.get(i + 2).copied().unwrap_or(0),
            ]) as usize;
            step += len;
        }
        i += step;
    }
    None
}

// ================================ O1 acceptance ================================

/// The four-trap table (plan §6 O1): kind at the instruction level, code
/// 150/151, value preserved as a `Value`, and the position fields resolved from
/// the actually executing bytecode.
#[test]
fn diag_four_trap_kinds_codes_values_and_positions() {
    let cases: [(&str, TrapKind, u16, Option<Value>); 4] = [
        (
            "require 404u16, false",
            TrapKind::Require,
            150,
            Some(Value::U16(404)),
        ),
        ("throw 404u16", TrapKind::Throw, 151, Some(Value::U16(404))),
        ("abort", TrapKind::Abort, 151, None),
        ("assert 1 == 2", TrapKind::Assert, 151, None),
    ];
    for (source, kind, code, value) in cases {
        let codes = crate::lang::lang_to_bytecode(source).expect(source);
        let op = match kind {
            TrapKind::Require => Bytecode::REQ,
            TrapKind::Throw => Bytecode::ERR,
            TrapKind::Abort => Bytecode::ABT,
            TrapKind::Assert => Bytecode::AST,
        };
        let pc = find_opcode(&codes, op).expect("trap opcode present in compiled source");

        let mut vm = diag_vm(VmDiagLevel::Full);
        let mut ctx = TestCtx::new();
        let err = run_main(&mut vm, &mut ctx, source).expect_err(source);
        // Frozen face: the trap text and classification are untouched by capture.
        let text = err.to_string();
        if kind == TrapKind::Require {
            assert!(
                text.starts_with("UserAbort(150): require failed: 404u16"),
                "{source}: {text}"
            );
            assert!(err.is_fault(), "{source}: {text}");
        } else {
            assert!(
                text.starts_with(&format!("ThrowAbort(151): VM return failed:")),
                "{source}: {text}"
            );
            assert!(err.is_fault(), "{source}: {text}");
        }

        let obs = take_obs(&mut vm).expect("full level must finalize a failed entry");
        assert_eq!(obs.kind, ExitKind::Fault, "{source}");
        assert_eq!(obs.code, code, "{source}");
        assert!(obs.returned.is_none(), "{source}");
        assert!(obs.gas.is_some(), "{source}: failed entries carry gas");
        assert_eq!(obs.chain.len(), 1, "{source}: Full level records the hop");
        assert_eq!(obs.chain[0].frames.len(), 1, "{source}: main root frame");
        assert_eq!(
            obs.chain[0].frames[0].sign, None,
            "{source}: main body frame has no user function sign"
        );
        let trap = obs.trap.expect("{source}: trap observation present");
        assert_eq!(trap.kind, kind, "{source}");
        assert_eq!(trap.code, code, "{source}");
        assert_eq!(trap.value, value, "{source}");
        assert_eq!(trap.depth, 0, "{source}: top-level trap depth");
        assert_eq!(trap.contract, None, "{source}: main entry has no contract");
        assert_eq!(
            trap.code_id,
            sys::calculate_hash(&codes),
            "{source}: code id hashes the executed bytecode"
        );
        assert_eq!(
            trap.pc as usize, pc,
            "{source}: pc points at the trap opcode"
        );
    }
}

/// Default-created VMs (level Off) never produce a record, before or after any
/// entry (I3: off behaves exactly like before the change).
#[test]
fn diag_default_off_yields_no_record() {
    let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
    let mut ctx = TestCtx::new();
    assert!(take_obs(&mut vm).is_none(), "fresh vm reads nothing");
    let err = run_main(&mut vm, &mut ctx, "require \"denied\", 1 == 2");
    assert!(err.is_err(), "the entry itself must still fail: {err:?}");
    assert!(take_obs(&mut vm).is_none(), "off level reads nothing");
}

/// Successful entries produce no record even at non-off levels (plan §4.2),
/// including a sandbox main entry that returns a non-zero value unchecked.
#[test]
fn diag_successful_entry_yields_no_record() {
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    let (_, v) = run_main(&mut vm, &mut ctx, "return nil").expect("nil return succeeds");
    assert!(v.is_nil());
    assert!(take_obs(&mut vm).is_none(), "success leaves no record");

    // Sandbox main skips the zero-return check: a non-zero return still succeeds.
    let codes: std::sync::Arc<[u8]> = crate::lang::lang_to_bytecode("return 7u8")
        .expect("compile")
        .into();
    let (_, any) = vm
        .call(
            &mut ctx,
            VmEntry::Raw(Box::new(VmRequest::SandboxMain {
                code_type: CodeType::Bytecode,
                codes,
            })),
        )
        .expect("sandbox main succeeds");
    assert_eq!(*any.downcast::<Value>().expect("value"), Value::U8(7));
    assert!(
        take_obs(&mut vm).is_none(),
        "sandbox success leaves no record"
    );
}

/// A nested `require` pierces to the outermost observation: the outer hop
/// carries the carrier code 95 while `trap` still reports the inner truth (I4).
#[test]
fn diag_nested_require_carries_through_carrier_95() {
    let caddr = contract_addr(31);
    let body = require_404_body();
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    install_abst_contract(&mut ctx, &caddr, AbstCall::PermitSAT, body.clone());

    let from = caddr.to_addr();
    let to = plain_addr(77);
    let routing = TransferRouting {
        action_kind: 0,
        from,
        to,
        asset: TransferAsset::Sat(field::Uint8::from(123u64)),
        authorize: true,
        receive: false,
    };
    // The outer entry drives the transfer hook synchronously, exactly like the
    // ACTION dispatch tail does; the re-encode inside `drive_transfer_inner`
    // turns the inner entry failure into the ActCallError(95) carrier.
    let err = vm
        .run_entry(&mut ctx, EntryKind::Main, None, |vm, ctx| {
            vm.drive_transfer_inner(ctx, routing, None)?;
            Ok(Value::Nil)
        })
        .expect_err("nested require must fail the outer entry");
    let text = err.to_string();
    assert!(
        text.contains("ActCallError(95)") && text.contains("UserAbort(150)"),
        "carrier chain text unchanged: {text}"
    );

    let obs = take_obs(&mut vm).expect("outermost failure finalizes");
    assert_eq!(obs.kind, ExitKind::Fault, "carrier is a fault: {text}");
    assert_eq!(obs.code, 95, "outermost code is the carrier code (I4)");
    let trap = obs.trap.expect("nested trap pierces through (I4)");
    assert_eq!(trap.kind, TrapKind::Require);
    assert_eq!(trap.code, 150);
    assert_eq!(trap.value, Some(Value::U16(404)));
    assert_eq!(trap.depth, 1, "trap born inside the nested entry");
    assert_eq!(
        trap.contract,
        Some(from),
        "trap contract is the called contract"
    );
    assert_eq!(
        trap.code_id,
        sys::calculate_hash(&body),
        "code id hashes the hook's executing bytecode"
    );
    assert_eq!(trap.pc as usize, 4, "pc points at REQ in the hook body");
}

/// A non-zero return rejected by the zero-value rule records the original
/// value in `returned`, classified as a text-coded Revert.
#[test]
fn diag_nonzero_return_rejection_records_returned() {
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    let err = run_main(&mut vm, &mut ctx, "return 7u8").expect_err("non-zero return is rejected");
    let text = err.to_string();
    assert!(
        text.contains("[revert]") && text.contains("main call return error code 7"),
        "{text}"
    );

    let obs = take_obs(&mut vm).expect("rejected return finalizes");
    assert_eq!(obs.kind, ExitKind::Revert, "{text}");
    assert_eq!(
        obs.code, DIAG_CODE_NONE,
        "textual rejection has no numeric code"
    );
    assert_eq!(
        obs.returned,
        Some(Value::U8(7)),
        "original return value preserved"
    );
    assert!(obs.trap.is_none(), "a rejection is not a trap");
    assert!(obs.gas.is_some());
}

/// Out-of-gas deaths carry no trap: the entry fails as a plain fault with the
/// gas error code and an empty trap slot.
#[test]
fn diag_oog_has_no_trap() {
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    ctx.gas = 400_000;
    let codes: std::sync::Arc<[u8]> =
        crate::lang::lang_to_bytecode("var x = 0u32\nwhile true { x = x + 1u32 }")
            .expect("compile")
            .into();
    let err = vm
        .call(
            &mut ctx,
            VmEntry::Raw(Box::new(VmRequest::Main {
                code_type: CodeType::Bytecode,
                codes,
            })),
        )
        .expect_err("the loop must exhaust the host gas budget");
    let text = err.to_string();
    assert!(text.contains("OutOfGas(31)"), "{text}");

    let obs = take_obs(&mut vm).expect("OOG finalizes an observation");
    assert_eq!(obs.kind, ExitKind::Fault, "{text}");
    assert_eq!(obs.code, ItrErrCode::OutOfGas as u16);
    assert!(obs.trap.is_none(), "OOG must stay trap-free");
    assert!(obs.returned.is_none());
    assert!(
        obs.gas.is_none(),
        "gas settlement failed, so the bucket is missing"
    );
}

/// A deferred-callback entry (the shape `drain_deferred` drives per callback)
/// finalizes its own outermost observation when it fails.
#[test]
fn diag_deferred_entry_failure_is_observable() {
    let caddr = contract_addr(41);
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    install_abst_contract(
        &mut ctx,
        &caddr,
        AbstCall::Deferred,
        vec![Bytecode::PU16 as u8, 0x00, 0x09, Bytecode::ERR as u8],
    );
    let err = vm
        .run_abst_entry(
            &mut ctx,
            AbstCall::Deferred,
            caddr.clone(),
            None,
            Value::Nil,
        )
        .expect_err("the deferred hook must fail");
    let text = err.to_string();
    assert!(text.contains("ThrowAbort(151)"), "{text}");

    let obs = take_obs(&mut vm).expect("deferred entry failure finalizes");
    assert_eq!(obs.kind, ExitKind::Fault, "{text}");
    assert_eq!(obs.code, 151);
    let trap = obs.trap.expect("throw trap present");
    assert_eq!(trap.kind, TrapKind::Throw);
    assert_eq!(trap.value, Some(Value::U16(9)));
    assert_eq!(trap.depth, 0);
    assert_eq!(trap.contract, Some(caddr.to_addr()));
}

/// After a nested failure the readable record is the outermost view, and the
/// read consumes it: the next failing entry produces a fresh record.
#[test]
fn diag_reentry_reads_outermost_and_read_consumes() {
    let caddr = contract_addr(51);
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    install_abst_contract(&mut ctx, &caddr, AbstCall::PermitSAT, require_404_body());
    let from = caddr.to_addr();
    let to = plain_addr(78);
    let routing = TransferRouting {
        action_kind: 0,
        from,
        to,
        asset: TransferAsset::Sat(field::Uint8::from(1u64)),
        authorize: true,
        receive: false,
    };
    vm.run_entry(&mut ctx, EntryKind::Main, None, |vm, ctx| {
        vm.drive_transfer_inner(ctx, routing, None)?;
        Ok(Value::Nil)
    })
    .expect_err("nested failure must fail the outer entry");

    let obs = take_obs(&mut vm).expect("first read succeeds");
    assert_eq!(
        obs.code, 95,
        "the record is the outermost view, not the inner 150"
    );
    assert!(take_obs(&mut vm).is_none(), "the read is consuming (once)");

    // A later failing entry replaces the record with its own truth.
    let err = run_main(&mut vm, &mut ctx, "require 7u16, false").expect_err("second failure");
    assert!(err.to_string().contains("require failed: 7u16"), "{err}");
    let obs = take_obs(&mut vm).expect("second read succeeds");
    assert_eq!(obs.code, 150, "the new failure owns the record");
    assert_eq!(obs.trap.expect("trap").value, Some(Value::U16(7)));
}

/// Failures before any VM entry starts (pre-checks outside `run_entry`) leave
/// nothing to read.
#[test]
fn diag_precheck_failure_yields_no_record() {
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    // SCRIPTMH owner with no p2sh registered: the transfer entry fails before
    // any entry frame is pushed.
    let owner = scriptmh_addr(9);
    let to = plain_addr(10);
    let err = vm.call(
        &mut ctx,
        VmEntry::TransferAuthorize {
            owner,
            to,
            action_kind: 0,
            payload: TransferAsset::Sat(field::Uint8::from(1u64)),
        },
    );
    assert!(err.is_err(), "p2sh lookup must fail the entry: {err:?}");
    assert!(
        take_obs(&mut vm).is_none(),
        "pre-check failure reads nothing"
    );

    // A plain (non-contract, non-scriptmh) owner is rejected at the boundary too.
    let err = vm.call(
        &mut ctx,
        VmEntry::TransferAuthorize {
            owner: plain_addr(11),
            to,
            action_kind: 0,
            payload: TransferAsset::Sat(field::Uint8::from(1u64)),
        },
    );
    assert!(err.is_err(), "non-contract owner must fail: {err:?}");
    assert!(take_obs(&mut vm).is_none(), "still nothing to read");
}

/// A swallowed inner failure (the AstSelect shape: only Revert is swallowed)
/// leaves no finalized record and no residue: the next entry's observation is
/// purely its own.
#[test]
fn diag_swallowed_revert_vanishes_at_next_entry() {
    let caddr = contract_addr(61);
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    // Non-zero return inside the hook: a Revert-class failure, the only kind a
    // host layer may swallow.
    install_abst_contract(
        &mut ctx,
        &caddr,
        AbstCall::Deferred,
        vec![Bytecode::PU8 as u8, 5, Bytecode::RET as u8],
    );
    let outcome = vm.run_entry(&mut ctx, EntryKind::Main, None, |vm, ctx| {
        // Swallow exactly like an AstSelect capture would.
        let _ = vm.run_abst_entry(
            &mut *ctx,
            AbstCall::Deferred,
            caddr.clone(),
            None,
            Value::Nil,
        );
        Ok(Value::Nil)
    });
    assert!(outcome.is_ok(), "the swallowing entry must succeed");
    assert!(
        take_obs(&mut vm).is_none(),
        "no record while the entry succeeded"
    );

    // The next failing entry owns a clean record: no residue from the swallow.
    let err = run_main(&mut vm, &mut ctx, "require 404u16, false").expect_err("fail");
    assert!(err.to_string().contains("require failed: 404u16"), "{err}");
    let obs = take_obs(&mut vm).expect("record for the new failure");
    assert_eq!(obs.code, 150);
    assert_eq!(
        obs.trap.expect("fresh trap only").value,
        Some(Value::U16(404))
    );
}

/// I6 (D14 two-level convergence): the same programs at both levels (`Off` and
/// `Full`) agree on gas, return values, error text, and classification, item by
/// item — success and every failure class, including the nested-carrier shape.
#[test]
fn diag_two_level_differential() {
    fn capture(
        level: VmDiagLevel,
        ctx_gas: Option<i64>,
        deploy: bool,
        drive: impl FnOnce(&mut NativeVm, &mut TestCtx) -> Ret<(GasBuckets, Value)>,
    ) -> (Ret<(GasBuckets, Value)>, bool) {
        let mut vm = diag_vm(level);
        let mut ctx = TestCtx::new();
        if let Some(gas) = ctx_gas {
            ctx.gas = gas;
        }
        if deploy {
            install_abst_contract(
                &mut ctx,
                &contract_addr(71),
                AbstCall::PermitSAT,
                require_404_body(),
            );
        }
        let res = drive(&mut vm, &mut ctx);
        let has_obs = take_obs(&mut vm).is_some();
        (res, has_obs)
    }

    fn run_main_source(
        source: &'static str,
    ) -> impl Fn(&mut NativeVm, &mut TestCtx) -> Ret<(GasBuckets, Value)> {
        move |vm, ctx| run_main(vm, ctx, source)
    }

    let from = contract_addr(71).to_addr();
    let to = plain_addr(80);
    let nested = move |vm: &mut NativeVm, ctx: &mut TestCtx| {
        let routing = TransferRouting {
            action_kind: 0,
            from,
            to,
            asset: TransferAsset::Sat(field::Uint8::from(1u64)),
            authorize: true,
            receive: false,
        };
        vm.run_entry(ctx, EntryKind::Main, None, |vm, ctx| {
            vm.drive_transfer_inner(ctx, routing, None)?;
            Ok(Value::Nil)
        })
    };

    struct Program {
        name: &'static str,
        ctx_gas: Option<i64>,
        deploy: bool,
        drive: Box<dyn Fn(&mut NativeVm, &mut TestCtx) -> Ret<(GasBuckets, Value)>>,
    }
    let programs = vec![
        Program {
            name: "success nil",
            ctx_gas: None,
            deploy: false,
            drive: Box::new(run_main_source("return nil")),
        },
        Program {
            name: "require trap",
            ctx_gas: None,
            deploy: false,
            drive: Box::new(run_main_source("require 404u16, false")),
        },
        Program {
            name: "throw trap",
            ctx_gas: None,
            deploy: false,
            drive: Box::new(run_main_source("throw 9u16")),
        },
        Program {
            name: "abort trap",
            ctx_gas: None,
            deploy: false,
            drive: Box::new(run_main_source("abort")),
        },
        Program {
            name: "assert trap",
            ctx_gas: None,
            deploy: false,
            drive: Box::new(run_main_source("assert 1 == 2")),
        },
        Program {
            name: "arithmetic failure",
            ctx_gas: None,
            deploy: false,
            drive: Box::new(run_main_source("var x = 250u8\nreturn x + 10u8")),
        },
        Program {
            name: "nonzero return rejected",
            ctx_gas: None,
            deploy: false,
            drive: Box::new(run_main_source("return 7u8")),
        },
        Program {
            name: "out of gas",
            ctx_gas: Some(400_000),
            deploy: false,
            drive: Box::new(|vm, ctx| {
                let codes: std::sync::Arc<[u8]> =
                    crate::lang::lang_to_bytecode("var x = 0u32\nwhile true { x = x + 1u32 }")
                        .expect("compile")
                        .into();
                vm.call(
                    ctx,
                    VmEntry::Raw(Box::new(VmRequest::Main {
                        code_type: CodeType::Bytecode,
                        codes,
                    })),
                )
                .map(|(gas, any)| (gas, *any.downcast::<Value>().expect("value")))
            }),
        },
        Program {
            name: "nested require carrier",
            ctx_gas: None,
            deploy: true,
            drive: Box::new(nested),
        },
    ];

    for p in &programs {
        let mut faces = Vec::new();
        for level in [VmDiagLevel::Off, VmDiagLevel::Full] {
            let (res, has_obs) = capture(level, p.ctx_gas, p.deploy, |vm, ctx| (p.drive)(vm, ctx));
            let face = match &res {
                Ok((gas, v)) => (Some(gas.clone()), Some(v.clone()), String::new(), true),
                Err(e) => (None, None, e.to_string(), e.is_fault()),
            };
            // Record presence follows the level exactly: Off never records,
            // Full records exactly when the entry failed.
            assert_eq!(
                has_obs,
                level == VmDiagLevel::Full && res.is_err(),
                "{}: record presence at {level:?}",
                p.name
            );
            faces.push(face);
        }
        for face in &faces[1..] {
            assert_eq!(
                face, &faces[0],
                "{}: levels must agree item by item",
                p.name
            );
        }
    }
}

// ================================ O2 acceptance ================================

/// The compiled executable bytes of a stored function, computed independently
/// by the test through the public `FnObj::exec_bytecodes` path (plan §9: the
/// code identity hashes this compiled product, not the stored payload).
fn function_exec_bytes(data: &[u8], conf: u8) -> Vec<u8> {
    let ctype = match conf {
        0 => CodeType::Bytecode,
        1 => CodeType::IRNode,
        other => panic!("unexpected function code conf {other}"),
    };
    let codes: std::sync::Arc<[u8]> = std::sync::Arc::from(data.to_vec());
    let fnobj = crate::rt::FnObj::plain(ctype, codes, 0, None);
    let gas = crate::rt::GasExtra::new(1, &STUB_VM_PARAMS);
    fnobj
        .exec_bytecodes(1, &gas)
        .expect("exec bytecodes compile")
        .as_slice()
        .to_vec()
}

fn compile_contract(src: &str) -> ContractSto {
    match crate::fitshc::compile(src) {
        Ok((contract, _, _)) => contract.into_sto(),
        Err(e) => panic!("{src}: {e}"),
    }
}

fn stored_function<'a>(
    sto: &'a ContractSto,
    sign: [u8; 4],
) -> &'a crate::contract::ContractUserFunc {
    sto.userfuncs
        .iter()
        .find(|f| f.sign.0 == sign)
        .unwrap_or_else(|| panic!("missing function {:02x?}", sign))
}

/// The entry-level failure chain at Full level: two hops, innermost first,
/// each with its own classification, code, and frame stack; Off captures
/// nothing (two-level boundary, D14).
#[test]
fn diag_chain_two_hops_inner_to_outer_with_level_boundary() {
    let caddr = contract_addr(81);
    let body = require_404_body();
    let from = caddr.to_addr();
    let to = plain_addr(90);
    let routing = || TransferRouting {
        action_kind: 0,
        from,
        to,
        asset: TransferAsset::Sat(field::Uint8::from(1u64)),
        authorize: true,
        receive: false,
    };
    let drive = |vm: &mut NativeVm, ctx: &mut TestCtx| {
        vm.run_entry(ctx, EntryKind::Main, None, |vm, ctx| {
            vm.drive_transfer_inner(ctx, routing(), None)?;
            Ok(Value::Nil)
        })
    };

    // Off level: nothing is captured at all.
    let mut vm = diag_vm(VmDiagLevel::Off);
    let mut ctx = TestCtx::new();
    install_abst_contract(&mut ctx, &caddr, AbstCall::PermitSAT, body.clone());
    assert!(drive(&mut vm, &mut ctx).is_err());
    assert!(take_obs(&mut vm).is_none(), "Off level must read nothing");

    // Full level: both hops, innermost first.
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    install_abst_contract(&mut ctx, &caddr, AbstCall::PermitSAT, body.clone());
    assert!(drive(&mut vm, &mut ctx).is_err());
    let obs = take_obs(&mut vm).expect("full level records");
    assert_eq!(obs.code, 95);
    assert_eq!(obs.chain.len(), 2, "two hops, innermost first");

    let inner = &obs.chain[0];
    assert_eq!(inner.depth, 1, "innermost hop sits at entry depth 1");
    assert_eq!(inner.entry, EntryKind::Abst);
    assert_eq!(inner.contract, Some(caddr.to_addr()));
    assert_eq!(inner.exit_kind, ExitKind::Fault);
    assert_eq!(inner.code, 150, "the inner hop reports its own truth");
    assert_eq!(inner.frames.len(), 1, "the hook's single frame");
    let f = &inner.frames[0];
    assert_eq!(f.contract, Some(caddr.to_addr()));
    assert_eq!(f.code_id, sys::calculate_hash(&body));
    assert_eq!(
        f.pc as usize, 5,
        "cursor semantics: one byte after the REQ trap instruction at 4"
    );
    assert_eq!(f.sign, None, "Abst hook frame has no FnSign");

    let outer = &obs.chain[1];
    assert_eq!(outer.depth, 0, "the outermost hop is last");
    assert_eq!(outer.entry, EntryKind::Main);
    assert_eq!(outer.contract, None, "main entries have no target contract");
    assert_eq!(outer.exit_kind, ExitKind::Fault);
    assert_eq!(outer.code, 95, "the outer hop carries the carrier code");
    // The harness drives the outer entry with a closure (no call tree), so
    // its hop degrades to no frames; bytecode-driven entries are covered by
    // the frame tests below.
    assert!(outer.frames.is_empty());
}

/// Recursion up to the call-depth cap yields a complete, correctly ordered
/// function stack: every frame's code identity is the compiled bytecode's
/// SHA3, computed independently by the test (plan §6 O2).
#[test]
fn diag_recursion_to_cap_yields_complete_ordered_frames() {
    let src = "pragma fitsh 1.0.0\ncontract Recurse {\n    \
               function rec(n: u8) -> u8 {\n        return call edit self.rec(n)\n    }\n}\n";
    let sto = compile_contract(src);
    let rec = stored_function(&sto, crate::rt::calc_func_sign("rec"));
    let rec_exec = function_exec_bytes(&rec.code_stuff.data.to_vec(), rec.code_stuff.conf.uint());
    let call_pos = find_opcode(&rec_exec, Bytecode::CALLSELF).expect("self call present");
    let call_end = call_pos + 1 + Bytecode::CALLSELF.metadata().param as usize;

    // Construct hook: push a u8 (rec declares `n: u8`), then tail into rec,
    // which recurses until the depth cap.
    let hook_body = {
        let mut v = vec![Bytecode::PU8 as u8, 1, Bytecode::CALLSELF as u8];
        v.extend_from_slice(&crate::rt::calc_func_sign("rec"));
        v.push(Bytecode::RET as u8);
        v
    };

    let caddr = contract_addr(91);
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    install_abst_contract(&mut ctx, &caddr, AbstCall::Construct, hook_body.clone());
    // The compiled contract's userfuncs must be installed too: reinstall with
    // both the user function and the Construct hook.
    let mut full_sto = sto;
    let mut abst = crate::contract::ContractAbstCall::default();
    abst.sign = field::Fixed1::from([AbstCall::Construct as u8]);
    abst.code_stuff = CodeStuff::try_from(CodePkg {
        conf: CodeType::Bytecode as u8,
        data: hook_body.clone(),
    })
    .expect("hook packages");
    full_sto.abstcalls.push(abst).expect("room");
    let mut st = VMState::wrap(&mut ctx.layer);
    st.contract_set(&caddr, &full_sto);
    st.contract_edition_set(&caddr, &full_sto.calc_edition());

    let err = vm
        .run_abst_entry(
            &mut ctx,
            AbstCall::Construct,
            caddr.clone(),
            None,
            Value::Nil,
        )
        .expect_err("recursion must hit the call-depth cap");
    let text = err.to_string();
    assert!(text.contains("OutOfCallDepth(37)"), "{text}");

    let obs = take_obs(&mut vm).expect("full level records the capped entry");
    assert_eq!(obs.code, ItrErrCode::OutOfCallDepth as u16);
    assert!(obs.trap.is_none(), "a depth cap is not a trap");
    assert_eq!(obs.chain.len(), 1, "a single (outermost) entry hop");
    let hop = &obs.chain[0];
    assert_eq!(hop.depth, 0);
    assert_eq!(hop.entry, EntryKind::Abst);
    assert_eq!(hop.contract, Some(caddr.to_addr()));
    assert_eq!(hop.exit_kind, ExitKind::Fault);

    let cap = vm_height_call_depth();
    assert_eq!(
        hop.frames.len(),
        cap - 1,
        "root + every recursion frame the cap admits ({} with cap {})",
        hop.frames.len(),
        cap
    );
    for (i, f) in hop.frames.iter().enumerate() {
        if i + 1 < hop.frames.len() {
            // Deepest-first: every recursion frame carries the rec code, its
            // function sign, and sits at its self-call resume cursor.
            assert_eq!(f.code_id, sys::calculate_hash(&rec_exec), "frame {i}");
            assert_eq!(f.pc as usize, call_end, "frame {i}");
            assert_eq!(f.contract, Some(caddr.to_addr()), "frame {i}");
            assert_eq!(
                f.sign,
                Some(crate::rt::calc_func_sign("rec")),
                "frame {i} carries rec selector"
            );
        } else {
            // The root frame is the Construct hook itself.
            assert_eq!(f.code_id, sys::calculate_hash(&hook_body), "root frame");
            let root_call_end = find_opcode(&hook_body, Bytecode::CALLSELF)
                .expect("self call present")
                + 1
                + Bytecode::CALLSELF.metadata().param as usize;
            assert_eq!(
                f.pc as usize, root_call_end,
                "root cursor after its self call"
            );
            assert_eq!(f.sign, None, "Construct root frame has sign == None");
        }
    }
}

/// `SpaceCap::call_depth` at the height the diag VMs run at (1).
fn vm_height_call_depth() -> usize {
    NativeVm::new(1, STUB_VM_PARAMS)
        .runtime
        .warm
        .space_cap
        .call_depth
}

/// Every failure class can produce its stack: trap, throw, arithmetic, and
/// out-of-gas deaths all yield a non-empty, correctly-identified frame list.
#[test]
fn diag_frames_available_for_each_failure_class() {
    let cases: [(&str, u16, Option<Bytecode>); 4] = [
        ("require 404u16, false", 150, Some(Bytecode::REQ)),
        ("throw 9u16", 151, Some(Bytecode::ERR)),
        ("var x = 250u8\nreturn x + 10u8", 90, Some(Bytecode::ADD)),
        ("var x = 0u32\nwhile true { x = x + 1u32 }", 31, None),
    ];
    for (source, code, failing_op) in cases {
        let mut vm = diag_vm(VmDiagLevel::Full);
        let mut ctx = TestCtx::new();
        if code == 31 {
            ctx.gas = 400_000;
        }
        let codes = crate::lang::lang_to_bytecode(source).expect(source);
        let err = run_main(&mut vm, &mut ctx, source).expect_err(source);
        assert!(
            err.to_string().contains(&format!("({code})")),
            "{source}: {err}"
        );
        let obs = take_obs(&mut vm).expect("full level records");
        assert_eq!(obs.chain.len(), 1, "{source}: single outermost hop");
        let hop = &obs.chain[0];
        assert_eq!(hop.depth, 0, "{source}");
        assert_eq!(hop.entry, EntryKind::Main, "{source}");
        assert_eq!(hop.exit_kind, ExitKind::Fault, "{source}");
        assert_eq!(hop.code, code, "{source}");
        assert_eq!(hop.frames.len(), 1, "{source}: the main root frame");
        let f = &hop.frames[0];
        assert_eq!(
            f.code_id,
            sys::calculate_hash(&codes),
            "{source}: code identity reproducible"
        );
        assert_eq!(f.contract, None, "{source}: main frame has no contract");
        assert_eq!(f.sign, None, "{source}: main frame has no function sign");
        if let Some(op) = failing_op {
            let pos = find_opcode(&codes, op).expect("failing opcode present");
            assert_eq!(
                f.pc as usize,
                pos + 1,
                "{source}: cursor sits after the failing instruction"
            );
        }
    }
}

/// Code identity is reproducible for IR-typed code too: the frame hashes the
/// `exec_bytecodes` compiled product, which the test computes independently
/// from its own IR serialization (plan §9). The source carries a terminal
/// return so the IR compiles (a bare `require` tail is rejected at the
/// boundary with `CodeNotWithEnd` before any frame exists).
#[test]
fn diag_code_identity_reproducible_for_ir_typed_code() {
    let source = "require 404u16, false\nreturn nil";
    let ircode = crate::lang::lang_to_ircode(source).expect(source);
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    let err = vm
        .call(
            &mut ctx,
            VmEntry::Raw(Box::new(VmRequest::Main {
                code_type: CodeType::IRNode,
                codes: std::sync::Arc::from(ircode.clone()),
            })),
        )
        .expect_err("trap must fail the IR entry");
    assert!(err.to_string().contains("UserAbort(150)"), "{err}");

    let obs = take_obs(&mut vm).expect("full level records");
    let f = &obs.chain[0].frames[0];
    let exec = function_exec_bytes(&ircode, CodeType::IRNode as u8);
    assert_eq!(
        f.code_id,
        sys::calculate_hash(&exec),
        "IR code identity hashes the exec_bytecodes compiled product"
    );
    assert_eq!(f.sign, None, "main IR frame has no function sign");
}

/// The two-level differential (D14) includes the deepest-recursion shape: at
/// the cap the behavior (gas, error text, classification) is identical across
/// `Off` and `Full`, and only `Full` carries the chain.
#[test]
fn diag_recursion_in_two_level_differential() {
    let src = "pragma fitsh 1.0.0\ncontract Recurse2 {\n    \
               function rec(n: u8) -> u8 {\n        return call edit self.rec(n)\n    }\n}\n";
    let sto = compile_contract(src);
    let _rec = stored_function(&sto, crate::rt::calc_func_sign("rec"));
    let hook_body = {
        let mut v = vec![Bytecode::PU8 as u8, 1, Bytecode::CALLSELF as u8];
        v.extend_from_slice(&crate::rt::calc_func_sign("rec"));
        v.push(Bytecode::RET as u8);
        v
    };
    let caddr = contract_addr(95);
    let mut full_sto = sto;
    let mut abst = crate::contract::ContractAbstCall::default();
    abst.sign = field::Fixed1::from([AbstCall::Construct as u8]);
    abst.code_stuff = CodeStuff::try_from(CodePkg {
        conf: CodeType::Bytecode as u8,
        data: hook_body,
    })
    .expect("hook packages");
    full_sto.abstcalls.push(abst).expect("room");

    let mut faces = Vec::new();
    for level in [VmDiagLevel::Off, VmDiagLevel::Full] {
        let mut vm = diag_vm(level);
        let mut ctx = TestCtx::new();
        let mut st = VMState::wrap(&mut ctx.layer);
        st.contract_set(&caddr, &full_sto);
        st.contract_edition_set(&caddr, &full_sto.calc_edition());
        drop(st);
        let res = vm.run_abst_entry(
            &mut ctx,
            AbstCall::Construct,
            caddr.clone(),
            None,
            Value::Nil,
        );
        let chain_len = match take_obs(&mut vm) {
            Some(obs) => obs.chain.len(),
            None => 0,
        };
        // Behavior face (gas/text/classification) must agree across levels;
        // the chain length is asserted separately because it is level-bound.
        let face = match &res {
            Ok((gas, _v)) => (Some(gas.clone()), String::new(), true),
            Err(e) => (None, e.to_string(), e.is_fault()),
        };
        assert_eq!(
            chain_len,
            if level == VmDiagLevel::Full { 1 } else { 0 },
            "chain length follows the level exactly at {level:?}"
        );
        faces.push(face);
    }
    for face in &faces[1..] {
        assert_eq!(
            face, &faces[0],
            "levels must agree item by item (deep recursion)"
        );
    }
}

// ================================ D13 fnsign acceptance ================================

/// Helper: install a compiled `ContractSto` (optionally attaching one Abst hook)
/// into `TestCtx`'s state layer.
fn install_sto_with_optional_abst(
    ctx: &mut TestCtx,
    addr: &ContractAddress,
    mut sto: ContractSto,
    abst_hook: Option<(AbstCall, Vec<u8>)>,
) {
    if let Some((sign, body)) = abst_hook {
        let mut abst = ContractAbstCall::default();
        abst.sign = field::Fixed1::from([sign as u8]);
        abst.code_stuff = CodeStuff::try_from(CodePkg {
            conf: CodeType::Bytecode as u8,
            data: body,
        })
        .expect("abst hook packages");
        sto.abstcalls.push(abst).expect("abst list has room");
    }
    let mut st = VMState::wrap(&mut ctx.layer);
    st.contract_set(addr, &sto);
    st.contract_edition_set(addr, &sto.calc_edition());
}

/// D13: nested `require` through a transfer Abst hook (`PermitSAT` →
/// `check_entry` → `check_leaf`): each user function frame carries
/// `Some(calc_func_sign(name))`, while the Abst hook root frame carries `None`.
#[test]
fn diag_sign_nested_require_via_transfer_abst_hook() {
    let src = r#"
pragma fitsh 1.0.0
contract Guarded {
    function check_leaf(x: u8) -> u8 {
        require 404u16, false
        return x
    }
    function check_entry(x: u8) -> u8 {
        return call edit self.check_leaf(x)
    }
}
"#;
    let sto = compile_contract(src);
    let leaf_fn = stored_function(&sto, crate::rt::calc_func_sign("check_leaf"));
    let entry_fn = stored_function(&sto, crate::rt::calc_func_sign("check_entry"));
    let leaf_exec = function_exec_bytes(
        &leaf_fn.code_stuff.data.to_vec(),
        leaf_fn.code_stuff.conf.uint(),
    );
    let entry_exec = function_exec_bytes(
        &entry_fn.code_stuff.data.to_vec(),
        entry_fn.code_stuff.conf.uint(),
    );

    let hook_body = {
        let mut v = vec![Bytecode::PU8 as u8, 1, Bytecode::CALLSELF as u8];
        v.extend_from_slice(&crate::rt::calc_func_sign("check_entry"));
        v.push(Bytecode::RET as u8);
        v
    };

    let caddr = contract_addr(101);
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    install_sto_with_optional_abst(
        &mut ctx,
        &caddr,
        sto,
        Some((AbstCall::PermitSAT, hook_body.clone())),
    );

    let routing = TransferRouting {
        action_kind: 0,
        from: caddr.to_addr(),
        to: plain_addr(102),
        asset: TransferAsset::Sat(field::Uint8::from(10u64)),
        authorize: true,
        receive: false,
    };
    let err = vm
        .run_entry(&mut ctx, EntryKind::Main, None, |vm, ctx| {
            vm.drive_transfer_inner(ctx, routing, None)?;
            Ok(Value::Nil)
        })
        .expect_err("nested require inside transfer hook must fail");
    assert!(
        err.to_string().contains("ActCallError(95)") && err.to_string().contains("UserAbort(150)"),
        "{err}"
    );

    let obs = take_obs(&mut vm).expect("Full level captures nested failure");
    assert_eq!(obs.code, 95);
    assert_eq!(obs.trap.as_ref().expect("trap").depth, 1);
    assert_eq!(obs.chain.len(), 2, "inner Abst hop + outer Main hop");

    let inner_hop = &obs.chain[0];
    assert_eq!(inner_hop.entry, EntryKind::Abst);
    assert_eq!(inner_hop.code, 150);
    assert_eq!(
        inner_hop.frames.len(),
        3,
        "deepest-first: check_leaf -> check_entry -> PermitSAT hook"
    );
    assert_eq!(
        inner_hop.frames[0].sign,
        Some(crate::rt::calc_func_sign("check_leaf"))
    );
    assert_eq!(inner_hop.frames[0].code_id, sys::calculate_hash(&leaf_exec));
    assert_eq!(inner_hop.frames[0].contract, Some(caddr.to_addr()));

    assert_eq!(
        inner_hop.frames[1].sign,
        Some(crate::rt::calc_func_sign("check_entry"))
    );
    assert_eq!(
        inner_hop.frames[1].code_id,
        sys::calculate_hash(&entry_exec)
    );
    assert_eq!(inner_hop.frames[1].contract, Some(caddr.to_addr()));

    assert_eq!(
        inner_hop.frames[2].sign, None,
        "PermitSAT Abst root frame has sign == None"
    );
    assert_eq!(inner_hop.frames[2].code_id, sys::calculate_hash(&hook_body));
    assert_eq!(inner_hop.frames[2].contract, Some(caddr.to_addr()));
}

/// D13: same-entry cross-contract `CALLEXT` frames carry each callee's `FnSign`,
/// `CODE_CALL` splice replaces `Frame.sign` in place, and the `Main` root body
/// frame carries `None`.
#[test]
fn diag_sign_callext_and_codecall_carry_selector_while_main_is_none() {
    let callee_addr = contract_addr(111);
    let proxy_addr = contract_addr(112);

    let callee_src = r#"
pragma fitsh 1.0.0
contract Callee {
    function external boom(x: u8) -> u8 {
        require 505u16, false
        return x
    }
    function splice_boom(x: u8) -> u8 {
        require 506u16, false
        return x
    }
}
"#;
    let proxy_src = r#"
pragma fitsh 1.0.0
contract Proxy {
    library [Callee]
    function external relay(x: u8) -> u8 {
        return call edit Callee.boom(x)
    }
}
"#;
    let callee_sto = compile_contract(callee_src);
    let proxy_sto = match crate::fitshc::compiler::compile_with_names(
        proxy_src,
        &[("Callee".to_string(), callee_addr.to_addr())],
    ) {
        Ok((contract, _, _)) => contract.into_sto(),
        Err(e) => panic!("proxy compile failed: {e}"),
    };

    let boom_fn = stored_function(&callee_sto, crate::rt::calc_func_sign("boom"));
    let splice_fn = stored_function(&callee_sto, crate::rt::calc_func_sign("splice_boom"));
    let relay_fn = stored_function(&proxy_sto, crate::rt::calc_func_sign("relay"));
    let boom_exec = function_exec_bytes(
        &boom_fn.code_stuff.data.to_vec(),
        boom_fn.code_stuff.conf.uint(),
    );
    let splice_exec = function_exec_bytes(
        &splice_fn.code_stuff.data.to_vec(),
        splice_fn.code_stuff.conf.uint(),
    );
    let relay_exec = function_exec_bytes(
        &relay_fn.code_stuff.data.to_vec(),
        relay_fn.code_stuff.conf.uint(),
    );

    // Part 1: Main root -> CALLEXT Proxy.relay -> CALLEXT Callee.boom
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    ctx.env.tx.addrs = vec![proxy_addr.to_addr()];
    install_sto_with_optional_abst(&mut ctx, &callee_addr, callee_sto.clone(), None);
    install_sto_with_optional_abst(&mut ctx, &proxy_addr, proxy_sto, None);

    let mut main_codes = vec![Bytecode::PU8 as u8, 7, Bytecode::CALLEXT as u8, 0];
    main_codes.extend_from_slice(&crate::rt::calc_func_sign("relay"));
    main_codes.push(Bytecode::RET as u8);

    let err = vm
        .call(
            &mut ctx,
            VmEntry::Raw(Box::new(VmRequest::Main {
                code_type: CodeType::Bytecode,
                codes: std::sync::Arc::from(main_codes.clone()),
            })),
        )
        .expect_err("CALLEXT chain must fail at Callee.boom");
    assert!(err.to_string().contains("require failed: 505u16"), "{err}");

    let obs = take_obs(&mut vm).expect("Full level captures CALLEXT failure");
    assert_eq!(obs.chain.len(), 1, "same-entry CALLEXT stays in one hop");
    let frames = &obs.chain[0].frames;
    assert_eq!(
        frames.len(),
        3,
        "deepest-first: Callee.boom -> Proxy.relay -> Main body"
    );

    assert_eq!(frames[0].sign, Some(crate::rt::calc_func_sign("boom")));
    assert_eq!(frames[0].contract, Some(callee_addr.to_addr()));
    assert_eq!(frames[0].code_id, sys::calculate_hash(&boom_exec));

    assert_eq!(frames[1].sign, Some(crate::rt::calc_func_sign("relay")));
    assert_eq!(frames[1].contract, Some(proxy_addr.to_addr()));
    assert_eq!(frames[1].code_id, sys::calculate_hash(&relay_exec));

    assert_eq!(
        frames[2].sign, None,
        "Main body root frame has sign == None"
    );
    assert_eq!(frames[2].contract, None);
    assert_eq!(frames[2].code_id, sys::calculate_hash(&main_codes));

    // Part 2: CODE_CALL splice replaces the current frame's sign in place.
    let mut splice_ctx = TestCtx::new();
    splice_ctx.env.tx.addrs = vec![callee_addr.to_addr()];
    install_sto_with_optional_abst(&mut splice_ctx, &callee_addr, callee_sto, None);

    let mut splice_main = vec![Bytecode::PU8 as u8, 7, Bytecode::CODE_CALL as u8, 0];
    splice_main.extend_from_slice(&crate::rt::calc_func_sign("splice_boom"));

    let err = vm
        .call(
            &mut splice_ctx,
            VmEntry::Raw(Box::new(VmRequest::Main {
                code_type: CodeType::Bytecode,
                codes: std::sync::Arc::from(splice_main),
            })),
        )
        .expect_err("CODE_CALL splice must fail at splice_boom");
    assert!(err.to_string().contains("require failed: 506u16"), "{err}");

    let obs = take_obs(&mut vm).expect("Full level captures splice failure");
    assert_eq!(obs.chain.len(), 1);
    assert_eq!(
        obs.chain[0].frames.len(),
        1,
        "CODE_CALL splices in place without pushing a second frame"
    );
    let spliced = &obs.chain[0].frames[0];
    assert_eq!(spliced.sign, Some(crate::rt::calc_func_sign("splice_boom")));
    assert_eq!(spliced.contract, Some(callee_addr.to_addr()));
    assert_eq!(spliced.code_id, sys::calculate_hash(&splice_exec));
}

/// D13: `Main` body and deploy `Construct` body root frames always carry
/// `sign == None`; a user function called from `Construct` carries its selector.
#[test]
fn diag_sign_main_and_deploy_construct_root_frames_are_none() {
    // 1. Direct Main failure -> single frame with sign == None.
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    let _ = run_main(&mut vm, &mut ctx, "require 1u8, false").expect_err("main fail");
    let obs = take_obs(&mut vm).expect("obs");
    assert_eq!(obs.chain.len(), 1);
    assert_eq!(obs.chain[0].frames.len(), 1);
    assert_eq!(obs.chain[0].frames[0].sign, None);
    assert_eq!(obs.chain[0].frames[0].contract, None);

    // 2. Direct deploy Construct failure -> single frame with sign == None.
    let caddr1 = contract_addr(121);
    install_abst_contract(&mut ctx, &caddr1, AbstCall::Construct, require_404_body());
    let _ = vm
        .run_abst_entry(&mut ctx, AbstCall::Construct, caddr1, None, Value::Nil)
        .expect_err("construct fail");
    let obs = take_obs(&mut vm).expect("obs");
    assert_eq!(obs.chain.len(), 1);
    assert_eq!(obs.chain[0].frames.len(), 1);
    assert_eq!(obs.chain[0].frames[0].sign, None);
    assert_eq!(obs.chain[0].frames[0].contract, Some(caddr1.to_addr()));

    // 3. Deploy Construct calling a user function -> child has sign, Construct root has None.
    let src = r#"
pragma fitsh 1.0.0
contract WithInit {
    function init_guard(x: u8) -> u8 {
        require 405u16, false
        return x
    }
}
"#;
    let sto = compile_contract(src);
    let hook_body = {
        let mut v = vec![Bytecode::PU8 as u8, 1, Bytecode::CALLSELF as u8];
        v.extend_from_slice(&crate::rt::calc_func_sign("init_guard"));
        v.push(Bytecode::RET as u8);
        v
    };
    let caddr2 = contract_addr(122);
    install_sto_with_optional_abst(
        &mut ctx,
        &caddr2,
        sto,
        Some((AbstCall::Construct, hook_body)),
    );
    let _ = vm
        .run_abst_entry(&mut ctx, AbstCall::Construct, caddr2, None, Value::Nil)
        .expect_err("construct -> init_guard fail");
    let obs = take_obs(&mut vm).expect("obs");
    assert_eq!(obs.chain.len(), 1);
    let frames = &obs.chain[0].frames;
    assert_eq!(frames.len(), 2);
    assert_eq!(
        frames[0].sign,
        Some(crate::rt::calc_func_sign("init_guard"))
    );
    assert_eq!(frames[1].sign, None, "Construct root body stays None");
}

/// D13: mutual recursion (`ping` <-> `pong`) hitting the call-depth cap stamps
/// every frame's `sign` in exact 1-to-1 correspondence with its function.
#[test]
fn diag_sign_mutual_recursion_to_cap_matches_each_frame() {
    let src = r#"
pragma fitsh 1.0.0
contract PingPong {
    function ping(n: u8) -> u8 {
        return call edit self.pong(n)
    }
    function pong(n: u8) -> u8 {
        return call edit self.ping(n)
    }
}
"#;
    let sto = compile_contract(src);
    let ping_sign = crate::rt::calc_func_sign("ping");
    let pong_sign = crate::rt::calc_func_sign("pong");
    let ping_fn = stored_function(&sto, ping_sign);
    let pong_fn = stored_function(&sto, pong_sign);
    let ping_id = sys::calculate_hash(&function_exec_bytes(
        &ping_fn.code_stuff.data.to_vec(),
        ping_fn.code_stuff.conf.uint(),
    ));
    let pong_id = sys::calculate_hash(&function_exec_bytes(
        &pong_fn.code_stuff.data.to_vec(),
        pong_fn.code_stuff.conf.uint(),
    ));

    let hook_body = {
        let mut v = vec![Bytecode::PU8 as u8, 1, Bytecode::CALLSELF as u8];
        v.extend_from_slice(&ping_sign);
        v.push(Bytecode::RET as u8);
        v
    };
    let caddr = contract_addr(131);
    let mut vm = diag_vm(VmDiagLevel::Full);
    let mut ctx = TestCtx::new();
    install_sto_with_optional_abst(
        &mut ctx,
        &caddr,
        sto,
        Some((AbstCall::Construct, hook_body.clone())),
    );

    let err = vm
        .run_abst_entry(&mut ctx, AbstCall::Construct, caddr, None, Value::Nil)
        .expect_err("mutual recursion must hit call-depth cap");
    assert!(err.to_string().contains("OutOfCallDepth(37)"), "{err}");

    let obs = take_obs(&mut vm).expect("Full level captures depth-cap stack");
    assert_eq!(obs.chain.len(), 1);
    let frames = &obs.chain[0].frames;
    let cap = vm_height_call_depth();
    assert_eq!(frames.len(), cap - 1);

    // Traverse from bottom (root Construct) to top (deepest):
    // depth 0 = Construct (None), depth 1 = ping, depth 2 = pong, depth 3 = ping, ...
    for (depth_from_root, f) in frames.iter().rev().enumerate() {
        if depth_from_root == 0 {
            assert_eq!(f.sign, None, "Construct root frame has sign == None");
            assert_eq!(f.code_id, sys::calculate_hash(&hook_body));
        } else if depth_from_root % 2 == 1 {
            assert_eq!(
                f.sign,
                Some(ping_sign),
                "odd depth {depth_from_root} = ping"
            );
            assert_eq!(f.code_id, ping_id, "odd depth {depth_from_root} code_id");
        } else {
            assert_eq!(
                f.sign,
                Some(pong_sign),
                "even depth {depth_from_root} = pong"
            );
            assert_eq!(f.code_id, pong_id, "even depth {depth_from_root} code_id");
        }
    }
}
