//! TESTRT WP-V §3.3: external-lib redirection seam tests. Covers the
//! §3.3.5 isolation matrix (one failure form per cell), the redirect
//! semantics of §3.3.1 (all four call keywords, tail / non-tail settlement
//! identical to the rv64im calc template, argv packed as one value, effect
//! passthrough, zero gas — probe P3) and the error dichotomy (host-internal
//! `Err` faults the run; domain failure is an ordinary receipt Value).
//!
//! Harness shape: a hand-crafted Main frame over assembled bytecode (the
//! `sandbox::build_call_codes` construction pattern) run through
//! `NativeVm::do_call` with explicit `FrameBindings`, so the lib_table is
//! fully controlled. `TestCtx::ext = Some(_)` is the orchestration host
//! (claims lib idxs through the Context seam); `None` keeps the production
//! defaults (chain-context shape).

use std::sync::Arc;

use base::Context;
use field::Address;

use crate::machine::test_ctx::{ExtLibBook, TestCtx};
use crate::machine::{NativeVm, VmHost};
use crate::rt::{
    Bytecode, CodeType, EntryKind, FnObj, FnSign, FrameBindings, GasTable, ItrErr, ItrErrCode,
    calc_func_sign,
};
use crate::value::Value;

fn run_sign() -> FnSign {
    calc_func_sign("run")
}

/// Contract-version (version-1) placeholder address for lib_table slots of
/// external idxs (probe P2): redirected calls never read the entry; an
/// unclaimed idx falls to real resolution and the contract-version shape
/// keeps the natural failure at `NotFindContract` instead of a
/// `ContractAddrErr` address-version rejection.
fn contract_placeholder(idx: u8) -> Address {
    let mut raw = [0u8; field::Address::SIZE];
    raw[0] = Address::VERSION_CONTRACT;
    raw[20] = idx;
    Address::from(raw)
}

fn push_bytes(codes: &mut Vec<u8>, bytes: &[u8]) {
    assert!(bytes.len() <= u8::MAX as usize);
    codes.push(Bytecode::PBUF as u8);
    codes.push(bytes.len() as u8);
    codes.extend_from_slice(bytes);
}

/// Assemble one short lib call (`CALLEXT`-family): op + lib idx + 4-byte
/// selector (the `SHORT_LIB_CALL_BODY_WIDTH` wire form).
fn short_lib_call(codes: &mut Vec<u8>, inst: Bytecode, lib: u8, selector: FnSign) {
    codes.push(inst as u8);
    codes.push(lib);
    codes.extend_from_slice(&selector);
}

fn run_main(codes: &[u8], lib_table: Arc<[Address]>, ctx: &mut TestCtx) -> Result<Value, ItrErr> {
    let mut vm = NativeVm::new(1, ctx.vm_params);
    let fnobj = FnObj::plain(CodeType::Bytecode, Arc::from(codes), 0, None);
    vm.do_call(
        ctx,
        EntryKind::Main.root_exec(),
        &fnobj,
        FrameBindings::root(Address::default(), lib_table),
        None,
        None,
    )
}

fn gas_spent(codes: &[u8], lib_table: Arc<[Address]>, ctx: &mut TestCtx) -> i64 {
    let before = ctx.gas;
    run_main(codes, lib_table, ctx).expect("gas measurement run must succeed");
    before - ctx.gas
}

/// §3.3.1 redirect semantics: all four call keywords (CALLEXT /
/// CALLEXTVIEW / CALLUSEVIEW / CALLUSEPURE) decode to `Invoke { Ext | Use }`
/// and redirect through the one arm; the argv leaves as the packed single
/// value; the effect discriminant crosses the seam (0/1/2); tail and
/// non-tail settle exactly like the rv64im calc template. The lib_table is
/// empty on purpose — a redirected idx's entry is never read (probe P2).
#[test]
fn claimed_lib_redirects_on_all_four_call_keywords() {
    let keywords = [
        (Bytecode::CALLEXT, 0u8),
        (Bytecode::CALLEXTVIEW, 1u8),
        (Bytecode::CALLUSEVIEW, 1u8),
        (Bytecode::CALLUSEPURE, 2u8),
    ];
    for (inst, effect_code) in keywords {
        // Non-tail: a RET follows the call, so the result is pushed and the
        // RET returns it.
        let mut codes = Vec::new();
        push_bytes(&mut codes, b"arg");
        short_lib_call(&mut codes, inst, 1, run_sign());
        codes.push(Bytecode::RET as u8);
        let mut ctx = TestCtx::new();
        let mut book = ExtLibBook::default();
        book.libs.insert(1);
        book.ret = Value::U64(777);
        ctx.ext = Some(book);
        let rv =
            run_main(&codes, Arc::from([]), &mut ctx).unwrap_or_else(|e| panic!("{inst:?}: {e}"));
        assert_eq!(rv, Value::U64(777), "{inst:?} non-tail");
        let book = ctx.ext.as_ref().unwrap();
        assert_eq!(book.calls.len(), 1, "{inst:?}");
        assert_eq!(book.calls[0].0, 1, "{inst:?} lib idx");
        assert_eq!(book.calls[0].1, run_sign(), "{inst:?} selector");
        assert_eq!(book.calls[0].2, effect_code, "{inst:?} effect code");
        assert_eq!(
            book.calls[0].3,
            Value::Bytes(b"arg".to_vec()),
            "{inst:?} param"
        );

        // Tail: the call is the final instruction — settle_return! fires
        // with no RET.
        let mut codes = Vec::new();
        push_bytes(&mut codes, b"arg");
        short_lib_call(&mut codes, inst, 1, run_sign());
        let mut ctx = TestCtx::new();
        let mut book = ExtLibBook::default();
        book.libs.insert(1);
        book.ret = Value::U64(777);
        ctx.ext = Some(book);
        let rv = run_main(&codes, Arc::from([]), &mut ctx)
            .unwrap_or_else(|e| panic!("{inst:?} tail: {e}"));
        assert_eq!(rv, Value::U64(777), "{inst:?} tail");
    }
}

/// Multi-argument calls reach the host as one packed Tuple argv (§3.3.1:
/// `pop_value` packs argv into a single value).
#[test]
fn redirect_param_is_the_packed_argv_single_value() {
    let mut codes = Vec::new();
    for n in [1u8, 2, 3] {
        codes.push(Bytecode::PU8 as u8);
        codes.push(n);
    }
    codes.push(Bytecode::PU8 as u8);
    codes.push(3);
    codes.push(Bytecode::PACKTUPLE as u8);
    short_lib_call(&mut codes, Bytecode::CALLEXT, 1, run_sign());
    codes.push(Bytecode::RET as u8);

    let mut ctx = TestCtx::new();
    let mut book = ExtLibBook::default();
    book.libs.insert(1);
    book.ret = Value::Nil;
    ctx.ext = Some(book);
    run_main(&codes, Arc::from([]), &mut ctx).unwrap();
    let book = ctx.ext.as_ref().unwrap();
    assert_eq!(book.calls.len(), 1);
    assert_eq!(
        book.calls[0].3,
        Value::pack_tuple([Value::U8(1), Value::U8(2), Value::U8(3)]).unwrap()
    );
}

/// Probe P3: the redirect itself bills nothing — the only cost difference
/// against a plain `RET`-terminated run is the CALLEXT opcode's own table
/// entry (no call base, no argv fees, no contract-load gas).
#[test]
fn redirect_bills_zero_gas_beyond_the_call_opcode() {
    let mut redirect_codes = Vec::new();
    push_bytes(&mut redirect_codes, b"xy");
    short_lib_call(&mut redirect_codes, Bytecode::CALLEXT, 1, run_sign());
    let mut plain_codes = Vec::new();
    push_bytes(&mut plain_codes, b"xy");
    plain_codes.push(Bytecode::RET as u8);

    let mut ctx = TestCtx::new();
    let mut book = ExtLibBook::default();
    book.libs.insert(1);
    book.ret = Value::Nil;
    ctx.ext = Some(book);
    let table = GasTable::new(1);
    let redirect_spent = gas_spent(&redirect_codes, Arc::from([]), &mut ctx);
    let plain_spent = gas_spent(&plain_codes, Arc::from([]), &mut ctx);
    assert_eq!(
        redirect_spent - plain_spent,
        table.gas(Bytecode::CALLEXT as u8) - table.gas(Bytecode::RET as u8),
        "external redirect must bill exactly the CALLEXT opcode"
    );
}

/// §3.3.5 cell (orchestration VM → real contract): an unclaimed idx falls
/// through to real lib-table resolution and faults — the orchestration host
/// has no contract behind the placeholder (NotFindContract), and the host
/// registry is never consulted for it.
#[test]
fn unclaimed_lib_falls_to_real_resolution_and_faults() {
    let mut codes = Vec::new();
    push_bytes(&mut codes, b"arg");
    short_lib_call(&mut codes, Bytecode::CALLEXT, 1, run_sign());
    codes.push(Bytecode::RET as u8);

    let mut ctx = TestCtx::new();
    let mut book = ExtLibBook::default();
    // claims idx 0 only; idx 1 is a real-contract target
    book.libs.insert(0);
    book.ret = Value::U64(777);
    ctx.ext = Some(book);
    let lib_table: Arc<[Address]> = Arc::from([contract_placeholder(0), contract_placeholder(1)]);
    let err = run_main(&codes, lib_table, &mut ctx).unwrap_err();
    assert_eq!(err.0, ItrErrCode::NotFindContract, "{err}");
    assert!(err.1.contains("cannot find contract edition"), "{err}");
    assert!(
        ctx.ext.as_ref().unwrap().calls.is_empty(),
        "unclaimed idx must not reach the host registry"
    );
}

/// §3.3.5 cell (tx body / production chain → external): with the seam at
/// its defaults the fast-path gate is `false`, so a hand-crafted external
/// call falls to real resolution and dies with the same production
/// "contract not exist" error — byte-identical to the pre-feature path.
#[test]
fn default_ctx_hand_crafted_external_call_falls_to_real_resolution() {
    let mut codes = Vec::new();
    push_bytes(&mut codes, b"arg");
    short_lib_call(&mut codes, Bytecode::CALLEXT, 0, run_sign());
    codes.push(Bytecode::RET as u8);

    let mut ctx = TestCtx::new(); // ext = None: production defaults
    let lib_table: Arc<[Address]> = Arc::from([contract_placeholder(0)]);
    let err = run_main(&codes, lib_table, &mut ctx).unwrap_err();
    assert_eq!(err.0, ItrErrCode::NotFindContract, "{err}");
    let placeholder = contract_placeholder(0);
    assert!(
        err.1.contains(&placeholder.to_readable()),
        "error must point at the resolved lib_table address: {err}"
    );
}

/// §3.3.5 cell (production chain → external, laziness): with no seam
/// override a context answers no bindings / no claimed libs / "no external
/// lib" (TestCtx without a book mirrors the base defaults exactly), and the
/// VmHost blanket impl forwards to the same answers. Combined with
/// `default_ctx_hand_crafted_external_call_falls_to_real_resolution` this
/// pins the inert production path end to end.
#[test]
fn context_seam_defaults_are_inert_and_forwarded() {
    let mut ctx = TestCtx::new();
    assert!(!Context::has_external_bindings(&ctx));
    for lib in [0u8, 1, 7, 255] {
        assert!(!Context::is_external_lib(&ctx, lib));
        assert!(!VmHost::is_external_lib(&ctx, lib));
    }
    assert!(!VmHost::has_external_bindings(&ctx));
    let err =
        Context::external_call(&mut ctx, 3, &run_sign(), 0, Box::new(Value::Nil)).unwrap_err();
    assert!(err.to_string().contains("no external lib"), "{err}");
}

/// §3.3.1 operand boundary (probe P2): the three `:80-82` checks run before
/// the redirect, so a Tuple argv beyond `MAX_FUNC_PARAM_LEN` is rejected
/// with `CastBeFnArgvFail` and never reaches the host.
#[test]
fn argv_boundary_checks_apply_before_the_redirect() {
    let mut codes = Vec::new();
    for _ in 0..16 {
        codes.push(Bytecode::PU8 as u8);
        codes.push(1);
    }
    codes.push(Bytecode::PU8 as u8);
    codes.push(16);
    codes.push(Bytecode::PACKTUPLE as u8);
    short_lib_call(&mut codes, Bytecode::CALLEXT, 1, run_sign());
    codes.push(Bytecode::RET as u8);

    let mut ctx = TestCtx::new();
    let mut book = ExtLibBook::default();
    book.libs.insert(1);
    book.ret = Value::Nil;
    ctx.ext = Some(book);
    let err = run_main(&codes, Arc::from([]), &mut ctx).unwrap_err();
    assert_eq!(err.0, ItrErrCode::CastBeFnArgvFail, "{err}");
    assert!(
        ctx.ext.as_ref().unwrap().calls.is_empty(),
        "boundary failure must fire before the host dispatch"
    );
}

/// §3.2.8 / §3.3.1 error dichotomy: a host-internal `Err` aborts the whole
/// orchestration run (fault carrying the host text); a domain failure is an
/// ordinary receipt Value the test body asserts on — the VM never treats it
/// as an error.
#[test]
fn host_error_faults_while_domain_failure_is_a_receipt_value() {
    let mut codes = Vec::new();
    push_bytes(&mut codes, b"arg");
    short_lib_call(&mut codes, Bytecode::CALLEXT, 1, run_sign());
    codes.push(Bytecode::RET as u8);

    // Host-internal fault: Err propagates as a fatal ItrErr.
    let mut ctx = TestCtx::new();
    let mut book = ExtLibBook::default();
    book.libs.insert(1);
    book.err = Some("simchain submit failed".to_owned());
    ctx.ext = Some(book);
    let err = run_main(&codes, Arc::from([]), &mut ctx).unwrap_err();
    assert_eq!(err.0, ItrErrCode::ActCallError, "{err}");
    assert!(err.1.contains("simchain submit failed"), "{err}");

    // Domain failure: a receipt tuple `(false, "…", 0, 0, 0)` is just a value.
    let receipt = Value::pack_tuple([
        Value::Bool(false),
        Value::Bytes(b"run rejected: insufficient funds".to_vec()),
        Value::U64(0),
        Value::U64(0),
        Value::U64(0),
    ])
    .unwrap();
    let mut ctx = TestCtx::new();
    let mut book = ExtLibBook::default();
    book.libs.insert(1);
    book.ret = receipt.clone();
    ctx.ext = Some(book);
    let rv = run_main(&codes, Arc::from([]), &mut ctx).unwrap();
    assert_eq!(rv, receipt);
}

/// REFACTOR §1.A (item 1, acceptance 5): the injected `main` submit slot rides the
/// SAME seam as the `test` slot — an orchestration-shaped host claiming the
/// main idx (2) redirects exactly like the test idx (1): argv packed as one
/// value, selector + effect cross intact, slot routing is the host's call.
/// The isolation matrix's four cells above are untouched — this only ADDS
/// the main-slot faces of the two orchestration/tx-body rows.
#[test]
fn main_slot_redirects_when_claimed_and_stays_uninjected_in_tx_bodies() {
    // Orchestration face: the host claims test (1) AND main (2); a call on
    // the main slot redirects with the submit selector and packed argv.
    let submit_sign = calc_func_sign("tx_transfer");
    let mut codes = Vec::new();
    push_bytes(&mut codes, b"payload");
    short_lib_call(&mut codes, Bytecode::CALLEXT, 2, submit_sign);
    codes.push(Bytecode::RET as u8);
    let mut ctx = TestCtx::new();
    let mut book = ExtLibBook::default();
    book.libs.insert(1);
    book.libs.insert(2);
    book.ret = Value::U64(1);
    ctx.ext = Some(book);
    let rv = run_main(&codes, Arc::from([]), &mut ctx)
        .unwrap_or_else(|e| panic!("main-slot redirect: {e}"));
    assert_eq!(rv, Value::U64(1));
    let book = ctx.ext.as_ref().unwrap();
    assert_eq!(book.calls.len(), 1);
    assert_eq!(book.calls[0].0, 2, "the main slot idx reaches the host");
    assert_eq!(book.calls[0].1, submit_sign);
    assert_eq!(
        book.calls[0].3,
        Value::Bytes(b"payload".to_vec()),
        "argv ABI identical to the test slot"
    );

    // Tx-body face (tx body does not inject the main slot): with the seam at its production
    // defaults the slot number carries NO magic — a hand-crafted call on the
    // main idx falls to real lib-table resolution and dies with the
    // production "contract not exist" error, byte-identical to any other
    // unclaimed idx (the driver only injects the binding into test-body
    // units; a main-call unit's bytecode can never spell it).
    let mut codes = Vec::new();
    push_bytes(&mut codes, b"arg");
    short_lib_call(&mut codes, Bytecode::CALLEXT, 2, submit_sign);
    codes.push(Bytecode::RET as u8);
    let mut ctx = TestCtx::new(); // ext = None: production defaults
    let lib_table: Arc<[Address]> = Arc::from([
        contract_placeholder(0),
        contract_placeholder(1),
        contract_placeholder(2),
    ]);
    let err = run_main(&codes, lib_table, &mut ctx).unwrap_err();
    assert_eq!(err.0, ItrErrCode::NotFindContract, "{err}");
    let placeholder = contract_placeholder(2);
    assert!(
        err.1.contains(&placeholder.to_readable()),
        "error must point at the resolved lib_table address: {err}"
    );
}
