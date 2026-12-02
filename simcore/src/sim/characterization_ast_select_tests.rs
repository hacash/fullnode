//! O0 characterization (plan §6 O0, §8 frozen surface): `AstSelect` swallows
//! child REVERTS and nothing else. The protocol layer only lets reverts pass
//! (`protocol/src/exec/action/ast.rs` — `Err(e) if e.is_revert()`), so a
//! trap inside an AST child fails the whole transaction: traps are the root
//! cause of any execution that ever produced one (plan §3.2). These tests
//! run the real `AstSelect` / `AstIf` execute bodies over scripted children
//! (an `Action` stub whose `execute` returns a chosen outcome), so the
//! capture face is pinned without a full chain.

#![cfg(test)]

use std::any::Any;
use std::sync::Arc;

use base::{
    ActOut, ActScope, Action, ActionCodec, ActionExecute, ActionRef, Context, Env, ExecFrom,
    ExecutionServices, LogEntry, P2sh, StateChunkRef, StateLayer, StateRead, TexLedger,
    Transaction, Vm,
};
use field::{Address, Encode, JSONFormater, ToJSON};
use protocol::action_std::{AstIf, AstSelect};
use sys::{Rerr, Ret, errf};

use super::state::FlatMemState;
use super::tx::StubTx;
use crate::standard_registry;

// ---------------------------------------------------------------------------
// Scripted child action: execute returns a chosen outcome.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Script {
    Ok,
    Revert(&'static str),
    Fault(&'static str),
    Abort(&'static str),
}

#[derive(Debug, Clone)]
struct ScriptedChild(Script);

impl Encode for ScriptedChild {
    fn size(&self) -> usize {
        0
    }
    fn encode_to(&self, _out: &mut Vec<u8>) {}
}

impl ToJSON for ScriptedChild {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        "{}".to_owned()
    }
}

impl ActionCodec for ScriptedChild {
    fn kind(&self) -> u16 {
        0xFFFE // test-only kind; dispatch only echoes it in error texts
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl Action for ScriptedChild {
    fn scope(&self) -> ActScope {
        ActScope::AST
    }
    // The default `as_execute` returns None (no execute surface); this test
    // stub MUST wire its `ActionExecute` impl in, exactly like the
    // `#[base::action]` derive does for real actions.
    fn as_execute(&self) -> Option<&dyn ActionExecute> {
        Some(self)
    }
}

impl ActionExecute for ScriptedChild {
    fn execute(&self, _ctx: &mut dyn Context) -> Ret<ActOut> {
        match &self.0 {
            Script::Ok => Ok((0, vec![1])),
            Script::Revert(msg) => Err(sys::Error::revert(*msg)),
            Script::Fault(msg) => Err(sys::Error::fault(*msg)),
            Script::Abort(msg) => Err(sys::Error::abort(*msg)),
        }
    }
}

fn child(script: Script) -> ActionRef {
    Arc::new(ScriptedChild(script))
}

// ---------------------------------------------------------------------------
// Minimal Context: only what `AstSelect::execute` touches; `exec_ast_child`
// runs the closure in place (the one method the harness must provide).
// ---------------------------------------------------------------------------

struct AstProbeCtx {
    services: Arc<dyn ExecutionServices>,
    env: Env,
    tx: StubTx,
    exec_from: ExecFrom,
    layer: FlatMemState,
    tex: TexLedger,
}

impl AstProbeCtx {
    fn new() -> Ret<Self> {
        let mut env = Env::default();
        env.tx.ty = 3; // AstSelect/AstIf: tx_min = 3
        Ok(Self {
            services: Arc::new(standard_registry()?),
            env,
            tx: StubTx::default(),
            exec_from: ExecFrom::Top,
            layer: FlatMemState::default(),
            tex: TexLedger::default(),
        })
    }
}

impl Context for AstProbeCtx {
    fn services(&self) -> Arc<dyn ExecutionServices> {
        self.services.clone()
    }
    fn env(&self) -> &Env {
        &self.env
    }
    fn tx(&self) -> &dyn Transaction {
        &self.tx
    }
    fn exec_from(&self) -> ExecFrom {
        self.exec_from
    }
    fn exec_from_set(&mut self, from: ExecFrom) {
        self.exec_from = from;
    }
    fn check_sign(&mut self, _adr: &Address) -> Rerr {
        Ok(())
    }
    fn layer(&mut self) -> &mut dyn StateLayer {
        &mut self.layer
    }
    fn emit_log(&mut self, _entry: LogEntry) {}
    fn gas_remaining(&self) -> i64 {
        i64::MAX / 4
    }
    fn gas_charge(&mut self, _gas: i64) -> Rerr {
        Ok(())
    }
    fn gas_rebate(&mut self, _gas: i64) -> Rerr {
        Ok(())
    }
    fn gas_initialize(&mut self, _budget: i64) -> Rerr {
        Ok(())
    }
    fn gas_refund(&mut self) -> Rerr {
        Ok(())
    }
    fn snapshot_volatile(&self) -> Box<dyn Any> {
        Box::new(())
    }
    fn restore_volatile(&mut self, _snap: Box<dyn Any>) {}
    fn action_call(&mut self, kind: u16, _body: Vec<u8>) -> Ret<ActOut> {
        errf!("ast probe context: action {kind:04x} has no chain side")
    }
    fn exec_ast_child(
        &mut self,
        run: &mut dyn FnMut(&mut dyn Context) -> Ret<ActOut>,
    ) -> Ret<ActOut> {
        run(self)
    }
    fn vm_take(&mut self) -> Option<Box<dyn Vm>> {
        None
    }
    fn vm_put(&mut self, _vm: Box<dyn Vm>) {}
    fn as_context_mut(&mut self) -> &mut dyn Context {
        self
    }
    fn release_chunk(self: Box<Self>) -> Ret<StateChunkRef> {
        errf!("ast probe context: no chunk lifecycle")
    }
    fn tex_ledger(&self) -> &TexLedger {
        &self.tex
    }
    fn p2sh_set(&mut self, _addr: Address, _p2sh: Box<dyn P2sh>) -> Rerr {
        Ok(())
    }
}

fn run_select(select: &AstSelect) -> Ret<ActOut> {
    let mut ctx = AstProbeCtx::new().expect("probe context");
    let action: ActionRef = Arc::new(select.clone());
    action.execute(ctx.as_context_mut())
}

fn run_if(if_node: &AstIf) -> Ret<ActOut> {
    let mut ctx = AstProbeCtx::new().expect("probe context");
    let action: ActionRef = Arc::new(if_node.clone());
    action.execute(ctx.as_context_mut())
}

// ---------------------------------------------------------------------------
// The capture face itself.
// ---------------------------------------------------------------------------

/// A reverted child is skipped (zero state, ok unchanged); later children
/// still run; the select succeeds when enough children succeed. The observed
/// value is the LAST successful child's return.
#[test]
fn ast_select_swallows_child_reverts_and_keeps_executing() {
    let select = AstSelect::create_by(
        1,
        2,
        vec![child(Script::Revert("biz fail")), child(Script::Ok)],
    )
    .unwrap();
    let (_, ret) = run_select(&select).expect("the reverted child must be swallowed");
    assert_eq!(ret, vec![1], "the last successful child's return wins");

    // All children reverted, min = 0: still a success (with the empty return).
    let select = AstSelect::create_by(
        0,
        1,
        vec![child(Script::Revert("a")), child(Script::Revert("b"))],
    )
    .unwrap();
    let (_, ret) = run_select(&select).expect("min = 0 keeps an all-reverted select green");
    assert!(ret.is_empty(), "no successful child → empty return");

    // All children reverted, min = 1: the select reverts with its NEUTRAL
    // text — the child's revert text does not leak through (it was
    // swallowed), which is exactly the contract the O1 observation must not
    // change.
    let select = AstSelect::create_by(1, 1, vec![child(Script::Revert("biz fail"))]).unwrap();
    let err = run_select(&select).unwrap_err();
    assert!(
        err.is_revert() && !err.is_fault() && !err.is_abort(),
        "an unmet min stays a revert: {err}"
    );
    assert_eq!(
        err.as_str(),
        "action ast select must succeed at least 1 but only 0"
    );
}

/// A FAULTING child fails the whole select: faults are never swallowed
/// (`Err(e) => return Err(e)`), the text passes through untouched — a trap
/// born inside an AST child is the root cause of the transaction.
#[test]
fn ast_select_does_not_swallow_faults() {
    let select = AstSelect::create_by(
        1,
        2,
        vec![
            child(Script::Fault("ActCallError(95): inner boom")),
            child(Script::Ok),
        ],
    )
    .unwrap();
    let err = run_select(&select).unwrap_err();
    assert!(
        err.is_fault() && !err.is_revert() && !err.is_abort(),
        "a child fault must stay a fault: {err}"
    );
    assert_eq!(err.as_str(), "ActCallError(95): inner boom");
}

/// An ABORT child fails the whole select the same way (the fatal family —
/// state-layer aborts ride the same non-capture path).
#[test]
fn ast_select_does_not_swallow_aborts() {
    let select =
        AstSelect::create_by(0, 1, vec![child(Script::Abort("fatal state stop"))]).unwrap();
    let err = run_select(&select).unwrap_err();
    assert!(
        err.is_abort() && !err.is_revert() && !err.is_fault(),
        "a child abort must stay an abort: {err}"
    );
    assert_eq!(err.as_str(), "fatal state stop");
    // Display face (§8 "[abort] " prefix).
    assert_eq!(err.to_string(), "[abort] fatal state stop");
}

/// AstIf: a reverted condition selects the ELSE branch (capture face again);
/// a faulting condition fails the whole node.
#[test]
fn ast_if_takes_else_on_reverted_condition_and_propagates_faults() {
    let empty = || AstSelect::create_by(0, 0, vec![]).unwrap();
    let cond_revert = AstIf::create_by(
        AstSelect::create_by(1, 1, vec![child(Script::Revert("cond says no"))]).unwrap(),
        AstSelect::create_by(1, 1, vec![child(Script::Ok)]).unwrap(),
        AstSelect::create_by(1, 1, vec![child(Script::Ok)]).unwrap(),
    );
    let (_, ret) = run_if(&cond_revert).expect("reverted cond must take the else branch");
    assert_eq!(ret, vec![1]);

    // The if-branch taken on success; its child value surfaces.
    let cond_ok = AstIf::create_by(
        AstSelect::create_by(1, 1, vec![child(Script::Ok)]).unwrap(),
        AstSelect::create_by(1, 1, vec![child(Script::Ok)]).unwrap(),
        empty(),
    );
    let (_, ret) = run_if(&cond_ok).expect("ok cond takes the if branch");
    assert_eq!(ret, vec![1]);

    // A faulting condition is not a revert: the whole AstIf fails.
    let cond_fault = AstIf::create_by(
        AstSelect::create_by(1, 1, vec![child(Script::Fault("kernel boom"))]).unwrap(),
        AstSelect::create_by(1, 1, vec![child(Script::Ok)]).unwrap(),
        empty(),
    );
    let err = run_if(&cond_fault).unwrap_err();
    assert!(err.is_fault(), "{err}");
    assert_eq!(err.as_str(), "kernel boom");

    // A reverted branch body (taken branch, not the condition) does NOT leak
    // its own text: the branch IS an AstSelect (min = 1), it swallows the
    // child revert and then fails on its own unmet min with the neutral
    // text. Fault children of the branch bypass this (pinned above).
    let branch_revert = AstIf::create_by(
        AstSelect::create_by(1, 1, vec![child(Script::Ok)]).unwrap(),
        AstSelect::create_by(1, 1, vec![child(Script::Revert("branch body failed"))]).unwrap(),
        empty(),
    );
    let err = run_if(&branch_revert).unwrap_err();
    assert!(
        err.is_revert(),
        "a taken branch's revert surfaces as the branch select's neutral revert: {err}"
    );
    assert_eq!(
        err.as_str(),
        "action ast select must succeed at least 1 but only 0"
    );
}
