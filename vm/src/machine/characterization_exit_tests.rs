//! O0 characterization (plan §6 O0, §8 frozen surface): the VM entry exit
//! contract as it exists TODAY, pinned before the exit-observation work
//! (O1+) touches these paths. Every assertion below is a golden sample of
//! current behavior — if one of them starts failing, an external text or
//! classification has changed; that is a consensus-visible break, not a
//! test to update.
//!
//! Coverage (plan §6 O0 deliverables 1+2, vm-level face):
//! - the four trap statements' codes, texts and Fault classification (§3.1);
//! - `abort` and `assert` merging to the byte-identical carrier (only the
//!   produce site can tell them apart — the fact that forces `trap.kind`
//!   capture at the produce point in O1);
//! - nonzero return → Revert in the four frozen value forms (`code N`,
//!   `bytes 0x…`, `object {json}`, `address …`) and zero returns accepted;
//!   SandboxMain skips the zero-value check entirely;
//! - the `ItrErr → sys::Error` carrier text face `Code(N): msg` (the building
//!   block of the nested carrier chains) and the `[revert] ` / `[abort] `
//!   Display prefixes;
//! - the deferred registry's authorization gate, dedup and LIFO drain order;
//! - unit tests for the extracted zero-return policy
//!   (`NativeVm::zero_return_reject_detail`).
//!
//! The `assert_lines` compile-mode face (assert/abort run as `REQ <line>`)
//! lives in `fitshc::characterization_assert_lines_runtime_tests`, next to
//! the compiler entry it drives.

#![cfg(test)]

use std::any::Any;
use std::sync::Arc;

use base::GasBuckets;
use field::Address;
use sys::Ret;

use crate::machine::test_ctx::{STUB_VM_PARAMS, TestCtx};
use crate::rt::{CodeType, ItrErr, ItrErrCode};
use crate::value::{ContractAddress, Value};

use super::deferred::DeferredRegistry;
use super::{NativeVm, VmRequest};

const MAIN_ADDR: &str = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9";

// ---------------------------------------------------------------------------
// Harness: the consensus Main entry exactly as `VmRequest::Main` drives it
// (run_entry → settle → check_vm_return_value), plus a SandboxMain variant.
// ---------------------------------------------------------------------------

fn compile(source: &str) -> Arc<[u8]> {
    crate::lang::lang_to_bytecode(source)
        .unwrap_or_else(|e| panic!("{source}: {e}"))
        .into()
}

fn run_main_codes(codes: Arc<[u8]>) -> Ret<(GasBuckets, Box<dyn Any>)> {
    let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
    let mut ctx = TestCtx::new();
    vm.run_request(
        &mut ctx,
        VmRequest::Main {
            code_type: CodeType::Bytecode,
            codes,
        },
    )
}

fn run_main(source: &str) -> Result<(GasBuckets, Value), sys::Error> {
    run_main_codes(compile(source)).map(|(gas, boxed)| {
        let rv = boxed
            .downcast::<Value>()
            .expect("main entry returns a Value");
        (gas, *rv)
    })
}

fn run_sandbox_main(source: &str) -> Result<(GasBuckets, Value), sys::Error> {
    let mut vm = NativeVm::new(1, STUB_VM_PARAMS);
    let mut ctx = TestCtx::new();
    vm.run_request(
        &mut ctx,
        VmRequest::SandboxMain {
            code_type: CodeType::Bytecode,
            codes: compile(source),
        },
    )
    .map(|(gas, boxed)| {
        let rv = boxed
            .downcast::<Value>()
            .expect("sandbox main entry returns a Value");
        (gas, *rv)
    })
}

// ---------------------------------------------------------------------------
// §3.1 + §8: the four trap statements' codes, texts and classification.
// ---------------------------------------------------------------------------

/// REQ / ERR / ABT / AST: `require` fails directly at the produce site with
/// `UserAbort(150)`; `throw` / `abort` / `assert` exit via `CallExit::Throw`
/// / `Abort` and merge at `CallFrame::start_call` into
/// `ThrowAbort(151): VM return failed: {value}`. All four are Fault, so
/// AstSelect never captures them (§3.1 table, §8 frozen texts).
#[test]
fn four_trap_statements_pin_codes_texts_and_fault_classification() {
    // REQ: the error value keeps its Value display form (`"denied"`,
    // `404u16`, `0x0102` — §8 "values in text always use Value's display format").
    let err = run_main("require \"denied\", 1 == 2").unwrap_err();
    assert!(
        err.is_fault() && !err.is_revert() && !err.is_abort(),
        "trap must stay Fault so AstSelect cannot capture it: {err}"
    );
    assert_eq!(err.as_str(), "UserAbort(150): require failed: \"denied\"");
    let err = run_main("require 404u16, false").unwrap_err();
    assert_eq!(err.as_str(), "UserAbort(150): require failed: 404u16");
    let err = run_main("require 0x0102, false").unwrap_err();
    assert_eq!(err.as_str(), "UserAbort(150): require failed: 0x0102");

    // ERR: `throw v` carries the thrown value into the merged text.
    let err = run_main("throw \"boom\"").unwrap_err();
    assert!(err.is_fault(), "{err}");
    assert_eq!(err.as_str(), "ThrowAbort(151): VM return failed: \"boom\"");
    let err = run_main("throw 42u64").unwrap_err();
    assert_eq!(err.as_str(), "ThrowAbort(151): VM return failed: 42u64");

    // ABT: `abort` merges with the Nil value.
    let err = run_main("abort").unwrap_err();
    assert!(err.is_fault(), "{err}");
    assert_eq!(err.as_str(), "ThrowAbort(151): VM return failed: nil");

    // AST: plain `assert` (assert_lines off) compiles to the AST opcode and
    // merges EXACTLY like abort — after the merge the two are byte-for-byte
    // identical, only the produce site could tell them apart (plan §3.1/§9;
    // this is why O1 must record trap.kind at the produce point).
    let abort_err = run_main("abort").unwrap_err();
    let assert_err = run_main("assert 1 == 2").unwrap_err();
    assert!(assert_err.is_fault(), "{assert_err}");
    assert_eq!(
        abort_err.as_str(),
        assert_err.as_str(),
        "abort and assert must merge to the identical carrier text"
    );
    assert_eq!(
        assert_err.as_str(),
        "ThrowAbort(151): VM return failed: nil"
    );

    // A true require / assert is a no-op: the entry succeeds.
    for source in ["require \"denied\", 1 == 1", "assert 1 == 1"] {
        let (_, rv) = run_main(&format!("{source}\nreturn nil")).unwrap();
        assert!(rv.is_nil(), "{source} must not fail");
    }
}

// ---------------------------------------------------------------------------
// §8: nonzero return → Revert in the four frozen value forms; zero returns
// accepted; SandboxMain skips the check.
// ---------------------------------------------------------------------------

/// A nonzero Main return is rejected as a Revert (AstSelect captures reverts)
/// with `{err_msg} return error {detail}`, `err_msg` = `main call` for the
/// consensus Main entry. The four frozen value faces: `code N`, `bytes 0x…`,
/// `object {json}`, `address …` (§8).
#[test]
fn nonzero_main_return_is_revert_in_the_four_frozen_value_forms() {
    // code N
    let err = run_main("return 404").unwrap_err();
    assert!(
        err.is_revert() && !err.is_fault() && !err.is_abort(),
        "a nonzero return must be a Revert: {err}"
    );
    assert_eq!(err.as_str(), "main call return error code 404");

    // bytes 0x…
    let err = run_main("return 0x0102").unwrap_err();
    assert!(err.is_revert(), "{err}");
    assert_eq!(err.as_str(), "main call return error bytes 0x0102");

    // object {json} — tuple(1, 2) renders as {"$tuple":[1,2]}
    let err = run_main("return tuple { 1, 2 }").unwrap_err();
    assert!(err.is_revert(), "{err}");
    assert_eq!(
        err.as_str(),
        "main call return error object {\"$tuple\":[1,2]}"
    );

    // address …
    let err = run_main(&format!("return {MAIN_ADDR}")).unwrap_err();
    assert!(err.is_revert(), "{err}");
    assert_eq!(
        err.as_str(),
        format!("main call return error address {MAIN_ADDR}")
    );

    // Bool(true) is the nonzero bool face.
    let err = run_main("return true").unwrap_err();
    assert!(err.is_revert(), "{err}");
    assert_eq!(err.as_str(), "main call return error code 1");
}

/// Zero returns are accepted by the consensus Main entry: Nil, Bool(false),
/// numeric zero at every width, empty and all-zero bytes — and the entry
/// still meters gas.
#[test]
fn zero_main_return_values_are_accepted() {
    for source in [
        "return nil",
        "return false",
        "return 0",
        "return 0u8",
        "return 0u64",
        "return 0x00",
        "return 0x0000",
    ] {
        let (gas, rv) =
            run_main(source).unwrap_or_else(|e| panic!("{source:?} must be accepted: {e}"));
        let accepted = rv.is_nil()
            || rv == Value::Bool(false)
            || rv == Value::U8(0)
            || rv == Value::U16(0)
            || rv == Value::U64(0)
            || matches!(&rv, Value::Bytes(b) if b.iter().all(|&byte| byte == 0));
        assert!(accepted, "{source:?} must return a zero value, got {rv:?}");
        assert!(gas.total() > 0, "{source:?} must still meter gas");
    }
}

/// SandboxMain skips `check_vm_return_value`: the sandbox caller owns the
/// value policy, so a nonzero return succeeds there while the same code is
/// rejected on the consensus Main entry (plan §3.2 "SandboxMain does not call").
#[test]
fn sandbox_main_entry_returns_nonzero_values_successfully() {
    let (gas, rv) = run_sandbox_main("return 404").expect("sandbox must accept nonzero returns");
    assert_eq!(rv, Value::U16(404));
    assert!(gas.total() > 0);
    // Zero returns behave the same, and traps still fail the sandbox entry
    // (the zero-value skip does not touch the trap path).
    let (_, rv) = run_sandbox_main("return nil").unwrap();
    assert!(rv.is_nil());
    let err = run_sandbox_main("require \"denied\", false").unwrap_err();
    assert_eq!(err.as_str(), "UserAbort(150): require failed: \"denied\"");
    // The exact contrast with the consensus entry, same code:
    let err = run_main("return 404").unwrap_err();
    assert!(err.is_revert(), "{err}");
}

// ---------------------------------------------------------------------------
// §8: the carrier text face (`Code(N): msg`) and the Display prefixes.
// ---------------------------------------------------------------------------

/// `From<ItrErr> for sys::Error` (vm/src/rt/error.rs) keeps the
/// `{:?}({}): {}` carrier face. These strings are the building blocks of the
/// nested carrier chains (`ActCallError(95): UserAbort(150): …`, §8) — every
/// entry hop re-encodes the inner error as exactly this text.
#[test]
fn itr_err_carrier_text_face_is_code_n_colon_msg() {
    let cases: [(ItrErrCode, &str, &str); 6] = [
        (
            ItrErrCode::UserAbort,
            "require failed: 404",
            "UserAbort(150): require failed: 404",
        ),
        (
            ItrErrCode::ThrowAbort,
            "VM return failed: 42u64",
            "ThrowAbort(151): VM return failed: 42u64",
        ),
        (
            ItrErrCode::ActCallError,
            "inner boom",
            "ActCallError(95): inner boom",
        ),
        (
            ItrErrCode::IntentError,
            "intent 3 not found",
            "IntentError(153): intent 3 not found",
        ),
        (
            ItrErrCode::DeferredError,
            "defer hook failed",
            "DeferredError(152): defer hook failed",
        ),
        (
            ItrErrCode::CallNotExist,
            "abst call Deferred not found",
            "CallNotExist(51): abst call Deferred not found",
        ),
    ];
    for (code, msg, want) in cases {
        let err: sys::Error = ItrErr::new(code, msg).into();
        assert_eq!(err.as_str(), want, "{code:?}");
        // Trap codes and ordinary faults stay Fault; only ActCallRevert is
        // Revert (error.rs mapping, §8 "error kind unchanged").
        assert!(err.is_fault(), "{code:?}: {err}");
        assert!(!err.is_revert() && !err.is_abort(), "{code:?}: {err}");
    }

    // ActCallRevert is the only revert carrier (§3.2 "the protocol layer swallows only Revert").
    let err: sys::Error = ItrErr::new(ItrErrCode::ActCallRevert, "biz fail").into();
    assert!(
        err.is_revert() && !err.is_fault() && !err.is_abort(),
        "{err}"
    );
    assert_eq!(err.as_str(), "ActCallRevert(96): biz fail");

    // State read/decode failures keep their fatal classification with the
    // stable codes (classification pinned in rt::error::tests; text here).
    let err: sys::Error = ItrErr::new(ItrErrCode::StateReadFailed, "disk").into();
    assert!(err.is_abort(), "{err}");
    assert_eq!(
        err.as_str(),
        format!(
            "StateReadFailed({}): disk",
            ItrErrCode::StateReadFailed as u8
        )
    );
}

/// §8 "`[revert] ` / `[abort] ` prefixes": the prefixes are the `sys::Error`
/// Display itself (sys/src/error.rs) — Fault prints bare, Revert prints
/// `[revert] `, Abort prints `[abort] `, Normal prints `[normal] `. The
/// revert+settle-fault merge (live `merge_upgrade` at `run_entry`) must
/// never let an entry whose execution failed downgrade to a capturable
/// Revert.
#[test]
fn sys_error_display_prefixes_and_merge_face_are_frozen() {
    assert_eq!(sys::Error::fault("x").to_string(), "x");
    assert_eq!(sys::Error::revert("biz").to_string(), "[revert] biz");
    assert_eq!(sys::Error::abort("fatal").to_string(), "[abort] fatal");
    assert_eq!(sys::Error::normal("ops").to_string(), "[normal] ops");

    // A revert mixed with a settle fault upgrades to fault (AstSelect must
    // not capture the entry — machine::entry tests exercise the entry path,
    // this pins the classification merge itself).
    let merged = sys::Error::revert("biz fail").merge_upgrade(sys::Error::fault("out of gas"));
    assert!(merged.is_fault() && !merged.is_revert(), "{merged}");
    assert!(
        merged.contains("out of gas") || merged.contains("biz fail"),
        "the primary (settle) text survives: {merged}"
    );
    // Fault displays without a prefix, so the merged face equals its msg.
    assert_eq!(merged.to_string(), merged.as_str());
}

// ---------------------------------------------------------------------------
// Deferred entries: registry gate, dedup and LIFO drain (plan §6 O0
// "deferred entry" — the registry face; the full chain through
// `drain_deferred` → `run_abst_entry(AbstCall::Deferred)` is pinned at the
// fitshc receipt level).
// ---------------------------------------------------------------------------

#[test]
fn deferred_registry_gates_on_payable_permit_auth_dedups_and_drains_lifo() {
    let caller = ContractAddress::calculate(
        &Address::from_readable(MAIN_ADDR).unwrap(),
        &field::Uint4::from(1u32),
    );
    let scope_a: base::IntentScope = Some(Some(11usize));
    let scope_b: base::IntentScope = Some(Some(22usize));

    let mut reg = DeferredRegistry::new();

    // No defer_auth (never inside a Permit*/Payable* entry) → DeferredError(152).
    let err = reg.register_current(&caller, scope_a).unwrap_err();
    assert_eq!(err.0, ItrErrCode::DeferredError, "{err}");
    assert!(
        err.1
            .contains("defer can only be registered from Permit*/Payable* abst entries"),
        "{err}"
    );

    // Authorized (as `abst_call_raw` does for `can_register_defer` kinds):
    // two distinct hooks register; the duplicate is rejected.
    let old = reg.replace_defer_auth(Some(caller));
    assert!(old.is_none());
    reg.register_current(&caller, scope_a).unwrap();
    reg.register_current(&caller, scope_b).unwrap();
    let dup = reg.register_current(&caller, scope_a).unwrap_err();
    assert_eq!(dup.0, ItrErrCode::DeferredError, "{dup}");
    assert!(
        dup.1
            .contains("duplicate deferred cleanup hook registration"),
        "{dup}"
    );

    // LIFO drain, and the auth swap restores the outer value.
    let drained = reg.drain_lifo();
    assert_eq!(drained.len(), 2, "LIFO order");
    assert_eq!(drained[0].addr, caller);
    assert_eq!(
        drained[0].intent_scope, scope_b,
        "last registered drains first"
    );
    assert_eq!(drained[1].intent_scope, scope_a);
    assert!(reg.drain_lifo().is_empty(), "drain consumes");
    let restored = reg.replace_defer_auth(old);
    assert_eq!(restored, Some(caller));
}

// ---------------------------------------------------------------------------
// The extracted zero-return policy (pure function, plan §6 O0 "zero-value decision extracted into
// a unit-testable pure function"): the whole value domain, one row per `Value` variant.
// ---------------------------------------------------------------------------

#[test]
fn zero_return_reject_detail_covers_the_value_domain() {
    let detail = |v: &Value| NativeVm::zero_return_reject_detail(v);

    // Accepted (zero) faces → None.
    assert_eq!(detail(&Value::Nil), None);
    assert_eq!(detail(&Value::Bool(false)), None);
    assert_eq!(detail(&Value::U8(0)), None);
    assert_eq!(detail(&Value::U16(0)), None);
    assert_eq!(detail(&Value::U32(0)), None);
    assert_eq!(detail(&Value::U64(0)), None);
    assert_eq!(detail(&Value::U128(0)), None);
    assert_eq!(detail(&Value::Bytes(vec![])), None);
    assert_eq!(detail(&Value::Bytes(vec![0, 0, 0])), None);
    assert_eq!(
        detail(&Value::Address(Address::from([0u8; Address::SIZE]))),
        None
    );

    // Rejected (nonzero) faces → the frozen detail texts.
    assert_eq!(detail(&Value::Bool(true)), Some("code 1".to_owned()));
    assert_eq!(detail(&Value::U8(7)), Some("code 7".to_owned()));
    assert_eq!(detail(&Value::U16(404)), Some("code 404".to_owned()));
    assert_eq!(detail(&Value::U32(404)), Some("code 404".to_owned()));
    assert_eq!(detail(&Value::U64(404)), Some("code 404".to_owned()));
    assert_eq!(detail(&Value::U128(404)), Some("code 404".to_owned()));
    assert_eq!(
        detail(&Value::Bytes(vec![1])),
        Some("bytes 0x01".to_owned())
    );
    assert_eq!(
        detail(&Value::Bytes(vec![0, 0, 1])),
        Some("bytes 0x000001".to_owned())
    );
    let who = Address::from_readable(MAIN_ADDR).unwrap();
    assert_eq!(
        detail(&Value::Address(who)),
        Some(format!("address {}", who.to_readable()))
    );
    let tuple =
        Value::Tuple(crate::value::TupleItem::new(vec![Value::U8(1), Value::U8(2)]).unwrap());
    assert_eq!(detail(&tuple), Some("object {\"$tuple\":[1,2]}".to_owned()));
    // A list compo is an object too (the Compo face of the same policy).
    let list = Value::Compo(
        crate::value::CompoItem::list(std::collections::VecDeque::from(vec![
            Value::U8(1),
            Value::U8(2),
        ]))
        .unwrap(),
    );
    assert_eq!(detail(&list), Some("object [1,2]".to_owned()));
}
