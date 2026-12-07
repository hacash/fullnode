use std::cell::RefCell;
use std::rc::Rc;

use crate::rt::Bytecode;

/*************************************/

/// WP-R6 (REFACTOR-LIST §6): how a spliced body's early returns exit the
/// block. Decided by the splicer after the body is parsed (see
/// `parse_spliced_body`); read back at codegen time by every
/// `IRNodeSpliceRet` of the block through the shared `SpliceExitCtx`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpliceRetMode {
    /// No statement-position early return in the body: every `return` keeps
    /// the WP-C semantics (tail value / branch value, transparent marker) and
    /// the emitted bytes are byte-identical to the pre-WP-R6 splice.
    PassThrough,
    /// Value-position splice with early returns and a fall-through path:
    /// `return e` degrades to `[e][PUT slot][JMPSL -> before the tail GET]`,
    /// the fall-through tail value is PUT into the slot, and the block ends
    /// with `[GET slot]`.
    SlotExit { slot: u8 },
    /// Value-position splice whose body terminates on every path
    /// (`splice_terminates`): the tail GET is omitted; `return e` degrades to
    /// `[e][JMPSL -> block end]` — the value stays on the stack (the
    /// sequence's trailing POP is placed after the jump and therefore
    /// skipped; a jump is a stack boundary for the verifier).
    StackExit,
    /// Statement-position splice (caller discards the value): `return e`
    /// degrades to `[e][POP][JMPSL -> block end]`; a bare `return` emits no
    /// value handling at all. No result slot is allocated.
    VoidExit,
}

/// WP-R6: shared per-spliced-block state for the splice exit patch list —
/// the `LoopPatch`-style placeholder/backfill mechanism for early returns.
/// `jumps` records the buffer-local offsets of the i16 displacement slots of
/// the emitted `JMPSL 0 0` placeholders; the enclosing `IRNodeSpliceBody`
/// backfills them once the block's tail position is known, then clears the
/// list (so nested already-finalized blocks are never shifted by an outer
/// buffer splice — see `compile.rs`'s snapshot/shift helpers).
#[derive(Debug)]
pub struct SpliceExitCtx {
    pub mode: SpliceRetMode,
    /// Statement-position (early) `return`s seen while parsing the body.
    pub early_count: usize,
    /// Pending jump-placeholder displacement slots (buffer-local offsets).
    pub jumps: Vec<usize>,
}

impl Default for SpliceExitCtx {
    fn default() -> Self {
        Self {
            mode: SpliceRetMode::PassThrough,
            early_count: 0,
            jumps: Vec::new(),
        }
    }
}

/// WP-R6: emit a `JMPSL 0 0` placeholder and record its displacement slot.
fn splice_exit_jump_placeholder(ctx: &Rc<RefCell<SpliceExitCtx>>, buf: &mut Vec<u8>) {
    buf.push(Bytecode::JMPSL as u8);
    let slot = buf.len();
    buf.push(0);
    buf.push(0);
    ctx.borrow_mut().jumps.push(slot);
}

/*************************************/

/// WP-C (§3.2.5) / WP-R6 (REFACTOR-LIST §6): marker around a `return e`
/// inside a spliced body.
///
/// A **value-position** construction (`early == false`, the WP-C form) keeps
/// the transparent semantics: bytecode, serialization and codegen pass
/// straight through to the wrapped node, and the sequence parsers recognize
/// "this subtree terminates the spliced function on every path"
/// (`splice_terminates`) so statements after a fully-returning if-else are
/// rejected as unreachable.
///
/// A **statement-position** construction (`early == true`, the WP-R6 form)
/// is an early return: at any nesting depth (while body, statement-if
/// branch, hand-written block) it degrades, per the block's
/// `SpliceRetMode`, to `[e][PUT slot][JMPSL -> tail]` (value-position splice
/// with fall-through), `[e][JMPSL -> block end]` (value-position splice,
/// fully-terminating body — value stays on the stack), or
/// `[e][POP][JMPSL -> block end]` / `[JMPSL]` (statement-position splice).
/// While the mode is still `PassThrough` (parse time, or a body with no
/// early return) the node stays transparent.
#[derive(Debug, Clone)]
pub struct IRNodeSpliceRet {
    pub node: Box<dyn IRNode>,
    pub ctx: Rc<RefCell<SpliceExitCtx>>,
    /// True for the WP-R6 statement-position (early-return) construction;
    /// false for the WP-C value-position (branch/tail value) construction.
    pub early: bool,
}

impl IRNode for IRNodeSpliceRet {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        1
    }
    fn hasretval(&self) -> bool {
        // Value-position (WP-C transparent) construction: the wrapped value
        // is the value, regardless of the block's mode.
        if !self.early {
            return self.node.hasretval();
        }
        // Early construction: the value travels through the slot (or is
        // popped); only the fully-terminating stack-exit form still "has" a
        // value on the taken path (its trailing POP is skipped by the jump).
        // Before the mode is decided (parse time) it parses like the value
        // form, which is also the transparent fallback.
        match self.ctx.borrow().mode.clone() {
            SpliceRetMode::PassThrough => self.node.hasretval(),
            SpliceRetMode::StackExit => true,
            _ => false,
        }
    }
    fn bytecode(&self) -> u8 {
        self.node.bytecode()
    }
    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        let mode = self.ctx.borrow().mode.clone();
        if !self.early || mode == SpliceRetMode::PassThrough {
            return self.node.codegen_into(buf);
        }
        let has_value = self.node.as_any().downcast_ref::<IRNodeEmpty>().is_none();
        match mode {
            SpliceRetMode::SlotExit { slot } => {
                self.node.codegen_into(buf)?;
                buf.push(Bytecode::PUT as u8);
                buf.push(slot);
                splice_exit_jump_placeholder(&self.ctx, buf);
            }
            SpliceRetMode::StackExit => {
                self.node.codegen_into(buf)?;
                splice_exit_jump_placeholder(&self.ctx, buf);
            }
            SpliceRetMode::VoidExit => {
                if has_value {
                    self.node.codegen_into(buf)?;
                    buf.push(Bytecode::POP as u8);
                }
                splice_exit_jump_placeholder(&self.ctx, buf);
            }
            SpliceRetMode::PassThrough => unreachable!(),
        }
        Ok(())
    }
    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        self.node.serialize()
    }
    fn print(&self) -> String {
        self.node.print()
    }
}

/// WP-R6 (REFACTOR-LIST §6): the spliced block itself. Behaves exactly like
/// the `IRNodeArray` (`IRBLOCK`/`IRBLOCKR`) the splicer built in WP-C while
/// the body has no early return (`SpliceRetMode::PassThrough` — the emitted
/// bytes are byte-identical), and additionally owns the splice exit patch
/// list: once the body is fully emitted it backfills every recorded
/// `JMPSL 0 0` placeholder with the displacement to the block's tail (before
/// the tail `GET` when there is one, the block end otherwise), then clears
/// the list.
#[derive(Debug, Clone)]
pub struct IRNodeSpliceBody {
    pub subs: Vec<Box<dyn IRNode>>,
    pub inst: Bytecode, // IRBLOCK | IRBLOCKR
    pub ctx: Rc<RefCell<SpliceExitCtx>>,
    /// `Some(slot)` for `SlotExit`: emit `GET slot` after the subs; the
    /// early-return jump target is the position right before it.
    pub tail_get: Option<u8>,
}

impl IRNode for IRNodeSpliceBody {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        self.subs.len()
    }
    fn hasretval(&self) -> bool {
        // Same contract as IRNodeArray: IRBLOCK never yields a value,
        // IRBLOCKR yields the last child's value. For SlotExit the last sub
        // is the PUT-wrapped fall-through tail (no value) — the block's value
        // comes from the tail GET emitted by `finish_tail`.
        match self.inst {
            Bytecode::IRBLOCK => false,
            _ if self.tail_get.is_some() => true,
            _ => match self.subs.last() {
                None => false,
                Some(s) => s.hasretval(),
            },
        }
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }
    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        let mode = self.ctx.borrow().mode.clone();
        if mode == SpliceRetMode::PassThrough {
            return compile_block_into(self.inst, &self.subs, buf);
        }
        splice_body_active_push(&self.ctx);
        let res = self.emit_active_with(buf, |node, buf| node.codegen_into(buf));
        splice_body_active_pop();
        res
    }
    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        if self.ctx.borrow().mode != SpliceRetMode::PassThrough {
            mark_active_splice_serialized();
        }
        // Same shape as IRNodeArray::serialize.
        let count = self
            .subs
            .iter()
            .filter(|a| !a.is_serialization_elided())
            .count();
        if count > u16::MAX as usize {
            return itr_err_fmt!(
                CompileError,
                "IRNodeSpliceBody length overflow: {} children serialize to {} stripped",
                self.subs.len(),
                count
            );
        }
        let mut children_bytes: Vec<u8> = Vec::new();
        for a in &self.subs {
            if a.is_serialization_elided() {
                continue;
            }
            let mut b = a.serialize()?;
            if b.is_empty() {
                return itr_err_fmt!(
                    CompileError,
                    "IRNodeSpliceBody child {:?} serialized to empty bytes without explicit elision",
                    a.bytecode()
                );
            }
            children_bytes.append(&mut b);
        }
        let mut bytes = iter::once(self.inst as u8)
            .chain((count as u16).to_be_bytes())
            .collect::<Vec<_>>();
        bytes.append(&mut children_bytes);
        Ok(bytes)
    }
    fn print(&self) -> String {
        let num = self.subs.len();
        if num == 0 {
            return format!("{:?} {}:", self.inst, num);
        }
        let mut buf = format!("{:?} {}:\n", self.inst, num);
        for a in &self.subs {
            buf.push_str(&a.print());
            buf.push('\n');
        }
        buf.pop();
        buf
    }
}

#[cfg(feature = "syntax")]
impl IRNodeSpliceBody {
    /// Active-path emission shared by `codegen_into` (plain context, emits
    /// each sub with `codegen_into`) and the loop-lowering context
    /// (`lower_splice_body_in_loop` in compile.rs, which emits each sub with
    /// `lower_in_loop` so the block's break/continue keep targeting the
    /// enclosing while). Applies the same POP discipline as
    /// `compile_block_into`, then the tail GET, then backfills the splice
    /// exit patch list and clears it.
    fn emit_active_with(
        &self,
        buf: &mut Vec<u8>,
        mut emit: impl FnMut(&dyn IRNode, &mut Vec<u8>) -> VmrtErr,
    ) -> VmrtRes<()> {
        let is_expr = self.inst == Bytecode::IRBLOCKR;
        // Block-expression tail check: skipped for SlotExit — the last sub is
        // the PUT-wrapped fall-through tail (no value); the block's value
        // comes from the tail GET. The parse-time check already ran against
        // the unwrapped tail.
        if is_expr && self.tail_get.is_none() {
            match self.subs.last() {
                None => {
                    return itr_err_fmt!(CompileError, "block expression cannot be empty");
                }
                Some(last) if !last.hasretval() => {
                    return itr_err_fmt!(CompileError, "block expression must return a value");
                }
                _ => {}
            }
        }
        for (idx, one) in self.subs.iter().enumerate() {
            emit(one.as_ref(), buf)?;
            if one.hasretval() && !(is_expr && idx + 1 == self.subs.len()) {
                buf.push(Bytecode::POP as u8);
            }
        }
        self.finish_tail(buf)
    }

    /// Tail GET emission + splice-exit patch backfill. The jump target is
    /// the position right before the GET (`SlotExit`) or the block end
    /// (`StackExit`/`VoidExit`).
    fn finish_tail(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        let target = buf.len();
        if let Some(slot) = self.tail_get {
            buf.push(Bytecode::GET as u8);
            buf.push(slot);
        }
        let jumps = std::mem::take(&mut self.ctx.borrow_mut().jumps);
        for slot_pos in jumps {
            let offset = target as i32 - (slot_pos as i32 + 2);
            write_i16_offset(buf, slot_pos, offset, "splice exit")?;
        }
        Ok(())
    }
}

/*************************************/

#[derive(Debug, Clone)]
pub struct IRNodeEmpty {}

impl IRNode for IRNodeEmpty {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn hasretval(&self) -> bool {
        false
    }
    fn bytecode(&self) -> u8 {
        0
    }

    #[cfg(feature = "syntax")]
    fn codegen(&self) -> VmrtRes<Vec<u8>> {
        Ok(vec![])
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, _buf: &mut Vec<u8>) -> VmrtRes<()> {
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn is_serialization_elided(&self) -> bool {
        true
    }
    fn print(&self) -> String {
        String::new()
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeTopStackValue {}

impl IRNode for IRNodeTopStackValue {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn hasretval(&self) -> bool {
        true
    }

    // This node is an internal, codegen-only placeholder that represents: “a value is already on the top of the stack”. It must never be serialized into ircode; if it ever leaks into serialization, it would create ambiguous/shifted IR streams.
    fn bytecode(&self) -> u8 {
        0
    }

    #[cfg(feature = "syntax")]
    fn codegen(&self) -> VmrtRes<Vec<u8>> {
        Ok(vec![])
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, _buf: &mut Vec<u8>) -> VmrtRes<()> {
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        itr_err_fmt!(CompileError, "IRNodeTopStackValue is codegen-only and cannot be serialized")
    }

    fn print(&self) -> String {
        "<TopStackValue>".to_string()
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeText {
    pub text: String,
}

impl IRNode for IRNodeText {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn hasretval(&self) -> bool {
        false
    }
    fn bytecode(&self) -> u8 {
        0
    }

    #[cfg(feature = "syntax")]
    fn codegen(&self) -> VmrtRes<Vec<u8>> {
        Ok(vec![])
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, _buf: &mut Vec<u8>) -> VmrtRes<()> {
        Ok(())
    }
}

impl IRNodeText {
    pub fn into_text(self) -> String {
        self.text
    }
}

/*************************************/

#[derive(Debug, Clone)]
pub struct IRNodeLeaf {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub text: String,
}

impl IRNode for IRNodeLeaf {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        // IRBREAK / IRCONTINUE must be lowered to JMPSL by the while-loop `LoopPatch`
        // sink (compile.rs); reaching here means they leaked outside a while body — fail loudly.
        if matches!(self.inst, Bytecode::IRBREAK | Bytecode::IRCONTINUE) {
            return itr_err_fmt!(
                CompileError,
                "{:?} appeared outside a while-loop body",
                self.inst
            );
        }
        buf.push(self.bytecode());
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        // Serialized IR keeps IRBREAK/IRCONTINUE as 1-byte leaves; they are lowered to JMPSL
        // in while-loop codegen and never appear in runtime bytecode.
        Ok(vec![self.inst as u8])
    }
    fn print(&self) -> String {
        format!("{:?}", self.inst)
    }
}

impl IRNodeLeaf {
    pub fn nop() -> Self {
        Self {
            hrtv: false,
            inst: Bytecode::NOP,
            text: "".to_owned(),
        }
    }
    pub fn notext(hrtv: bool, inst: Bytecode) -> Self {
        Self {
            hrtv,
            inst,
            text: "".to_owned(),
        }
    }
    pub fn nop_box() -> Box<dyn IRNode> {
        Box::new(Self::nop())
    }
    pub fn as_text(&self) -> &String {
        &self.text
    }
}

/*************************************/

#[derive(Debug, Clone)]
pub struct IRNodeParam1 {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: u8,
    pub text: String,
}

impl IRNode for IRNodeParam1 {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        buf.push(self.bytecode());
        buf.push(self.para);
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        // IR serialized form is prefix-coded: [opcode][param...]
        Ok(vec![self.bytecode(), self.para])
    }
    fn print(&self) -> String {
        format!("{:?} {}", self.inst, self.para)
    }
}

impl IRNodeParam1 {
    pub fn into_text(self) -> String {
        self.text
    }
    pub fn to_text(&self) -> String {
        self.text.clone()
    }
    pub fn as_text(&self) -> &String {
        &self.text
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeParam2 {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: [u8; 2],
}

impl IRNode for IRNodeParam2 {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        buf.push(self.bytecode());
        buf.extend_from_slice(&self.para);
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        // IR serialized form is prefix-coded: [opcode][param...]
        Ok(iter::once(self.bytecode()).chain(self.para).collect())
    }
    fn print(&self) -> String {
        format!("{:?} {} {}", self.inst, self.para[0], self.para[1])
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeParams {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: Vec<u8>,
}

impl IRNode for IRNodeParams {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        buf.push(self.bytecode());
        buf.extend_from_slice(&self.para);
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        // IR serialized form is prefix-coded: [opcode][param...]
        Ok(iter::once(self.bytecode())
            .chain(self.para.iter().copied())
            .collect())
    }
    fn print(&self) -> String {
        let parastr = hex::encode(&self.para);
        format!("{:?} 0x{}", self.inst, parastr)
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeParamsSingle {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: Vec<u8>,
    pub subx: Box<dyn IRNode>,
}

impl IRNode for IRNodeParamsSingle {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        1
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        self.subx.codegen_into(buf)?;
        buf.push(self.bytecode());
        buf.extend_from_slice(&self.para);
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        Ok(iter::once(self.bytecode())
            .chain(self.para.clone())
            .chain(self.subx.serialize()?)
            .collect())
    }
    fn print(&self) -> String {
        let parastr = hex::encode(&self.para);
        let substr = self.subx.print();
        format!("{:?} 0x{} {}", self.inst, parastr, substr)
    }
}

/*************************************/

#[derive(Debug, Clone)]
pub struct IRNodeWrapOne {
    pub node: Box<dyn IRNode>,
}

impl std::ops::Deref for IRNodeWrapOne {
    type Target = Box<dyn IRNode>;
    fn deref(&self) -> &Box<dyn IRNode> {
        &self.node
    }
}

impl std::ops::DerefMut for IRNodeWrapOne {
    fn deref_mut(&mut self) -> &mut Box<dyn IRNode> {
        &mut self.node
    }
}

impl IRNode for IRNodeWrapOne {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        1
    }
    fn hasretval(&self) -> bool {
        self.node.hasretval()
    }
    fn bytecode(&self) -> u8 {
        self.node.bytecode()
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        self.node.codegen_into(buf)
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        self.node.serialize()
    }
    fn print(&self) -> String {
        format!("({})", self.node.print())
    }
}

/*************************************/

/// M2-core: a transparent type-attachment wrapper (plan §8.6 item 3, L1
/// sideband). Serialization, codegen and print delegate to the inner node —
/// the codec and the decompiler see exactly the wrapped instructions; the
/// parser consumes `l1` to type field accesses, `as` retyping and
/// construction results. `hrtv` lets stack fragments (decode guards built
/// from statement-shaped subs) declare their honest stack effect.
#[derive(Debug, Clone)]
pub struct IRNodeTyped {
    pub hrtv: bool,
    pub node: Box<dyn IRNode>,
    pub l1: crate::ir::struct_schema::L1Ty,
}

impl IRNode for IRNodeTyped {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        self.node.subs()
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.node.bytecode()
    }

    #[cfg(feature = "syntax")]
    fn checkretval(&self) -> Rerr {
        if self.hrtv {
            return Ok(());
        }
        self.node.checkretval()
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        self.node.codegen_into(buf)
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        self.node.serialize()
    }
    fn print(&self) -> String {
        self.node.print()
    }
}

/*************************************/

/// C8 (plan §C8): a named-constant reference inside a function body. The
/// parser wraps every reference resolved through a `SymbolEntryV2::Const`
/// (`syntax/context.rs::resolve_symbol`) in this marker; the wrapped node is
/// the constant's whole compile-time face (the push + cast chain that C9's
/// value-slot regions cover — one marker per independent reference).
///
/// Fully transparent at emission: `bytecode` / `hasretval` / `codegen_into`
/// / `serialize` / `print` delegate, so the emitted bytes are byte-identical
/// to the pre-C8 inlined chain. What the marker changes is the FOLD law: the
/// constant-folder treats a marker operand as a read-only variable face —
/// never a fold participant (`combine_uint_literals` keeps the pair raw),
/// while the width machinery (`literal_inner`, `l1_of`, rv64's
/// `children`/`shape_view`) sees through it so cluster checks, comparison
/// width-alignment casts and value extraction keep working.
///
/// This node type is the C9 emission-time region signal: the emitter's walk
/// (plan C9 task 2) downcasts it to bracket one relocation region per
/// reference. Never strip it during IR construction.
///
/// C9 wire-A: the marker carries the constant's SLOT NAME (`name`, set at the
/// single wrap point `resolve_symbol`) and its own `codegen_into` records the
/// emitted chain's [start, end) span into the emission-time relocation
/// recorder (`compile.rs` — the sub-buffer splice points fold the frames into
/// final function-code coordinates). The name is metadata only: emission
/// bytes are unchanged.
#[derive(Debug, Clone)]
pub struct IRNodeConstRef {
    pub node: Box<dyn IRNode>,
    pub name: std::sync::Arc<str>,
}

impl IRNode for IRNodeConstRef {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        self.node.subs()
    }
    fn hasretval(&self) -> bool {
        self.node.hasretval()
    }
    fn bytecode(&self) -> u8 {
        self.node.bytecode()
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        let start = buf.len();
        let res = self.node.codegen_into(buf);
        if res.is_ok() {
            // C9 task 2: this chain IS one relocation region. The recorder is
            // inert outside an emission window (test/inspection paths).
            crate::ir::c9_record_region(&self.name, start, buf.len());
        }
        res
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        self.node.serialize()
    }
    fn print(&self) -> String {
        self.node.print()
    }
}

/*************************************/

/// Kind of the receiver a value-form struct field access hangs off — the
/// field WRITE lowering needs it to pick the write-back instruction
/// (slot `PUT` vs container `ITEMSET`; plan §8.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldBaseKind {
    /// A local slot (`GET idx`): write-back is `PUT idx`.
    Slot(u8),
    /// A container item (`ITEMGET`): write-back is `ITEMSET` (the D-S10
    /// value-item patch; reachable once containers carry element types).
    ItemGet,
    /// A direct field of a reference-form struct (`q.x`): write-back is
    /// in-place `ITEMSET` at `ref_idx` (plan §8.10).
    RefItem(u8),
    /// A scalar leaf inside a nested value-form field of a reference-form
    /// struct (`q.a.x`): read is `ITEMGET(q, ref_idx)` + fixed CUT/BYTE;
    /// write is `ITEMGET` -> `BUFSET` -> `ITEMSET` (plan §8.10).
    RefNested { ref_idx: u8 },
    /// Any other expression — reads only; field assignment is a compile
    /// error (a temporary has no storage to write back into).
    Opaque,
}

/// M2-core: a value-form struct field READ — the lowered `read` node plus
/// the metadata the field WRITE rebuilds from (base, flattened offset,
/// width, base kind, L1 type). Fully transparent: serialization, codegen
/// and print delegate to `read`.
#[derive(Debug, Clone)]
pub struct IRNodeFieldRead {
    pub read: Box<dyn IRNode>,
    /// The receiver expression (slot GET, ITEMGET, ...).
    pub base: Box<dyn IRNode>,
    /// Flattened static byte offset of the field (0 for varlen fields).
    pub off: u16,
    /// Field byte width (0 for varlen fields — dynamic length).
    pub len: u16,
    /// The leaf scalar type (Bytes for varlen fields / nested reads).
    pub leaf: crate::value::ValueTy,
    /// True when the field is a varlen (`bytes`) field: reads walk the
    /// prefix chain, writes rebuild the whole buffer.
    pub is_var: bool,
    pub base_kind: FieldBaseKind,
    pub l1: crate::ir::struct_schema::L1Ty,
}

impl IRNode for IRNodeFieldRead {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        self.read.subs()
    }
    fn hasretval(&self) -> bool {
        self.read.hasretval()
    }
    fn bytecode(&self) -> u8 {
        self.read.bytecode()
    }

    #[cfg(feature = "syntax")]
    fn checkretval(&self) -> Rerr {
        self.read.checkretval()
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        self.read.codegen_into(buf)
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        self.read.serialize()
    }
    fn print(&self) -> String {
        self.read.print()
    }
}

/*************************************/

#[derive(Debug, Clone)]
pub struct IRNodeSingle {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub subx: Box<dyn IRNode>,
}

impl IRNode for IRNodeSingle {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        1
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        Ok(iter::once(self.bytecode())
            .chain(self.subx.serialize()?)
            .collect())
    }
    fn print(&self) -> String {
        let substr = self.subx.print();
        format!("{:?} {}", self.inst, substr)
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        self.subx.codegen_into(buf)?;
        buf.push(self.bytecode());
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeDouble {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub subx: Box<dyn IRNode>,
    pub suby: Box<dyn IRNode>,
}

impl IRNode for IRNodeDouble {
    fn as_any(&self) -> &dyn Any {
        self
    }

    #[cfg(feature = "syntax")]
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn subs(&self) -> usize {
        2
    }
    fn level(&self) -> u8 {
        match OpTy::from_bytecode(self.inst) {
            Ok(t) => t.level(),
            _ => 0,
        }
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        if self.inst == Bytecode::IRWHILE {
            // WP-R6 (IRWHILE lowering): splice-exit placeholders inside the
            // compiled subtree are in subtree-local coordinates; shift the
            // window recorded during its compilation by the base at which it
            // is appended here. (The mark must be taken BEFORE the subtree is
            // compiled — `compile_double` runs inside the `if let` of the
            // generic path below, after which the window would be empty.)
            let mark = splice_jumps_mark();
            // C9: same bracketing for the relocation regions recorded while
            // the subtree compiles (compile_while folds its inner frames;
            // this frame re-bases the whole compiled loop at buf.len()).
            let region_mark = crate::ir::c9_region_mark();
            let codes = compile_double(self.inst, &self.subx, &self.suby)?
                .expect("IRWHILE lowers through compile_double");
            let win = splice_jumps_window(&mark);
            let regions = crate::ir::c9_region_drain(region_mark);
            splice_jumps_shift(&win, buf.len());
            crate::ir::c9_region_fold(regions, buf.len());
            buf.extend(codes);
            return Ok(());
        }
        self.subx.codegen_into(buf)?;
        self.suby.codegen_into(buf)?;
        buf.push(self.bytecode());
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        Ok(iter::once(self.bytecode())
            .chain(self.subx.serialize()?)
            .chain(self.suby.serialize()?)
            .collect::<Vec<u8>>())
    }
    fn print(&self) -> String {
        let subxstr = self.subx.print();
        let subystr = self.suby.print();
        format!("{:?} {} {}", self.inst, subxstr, subystr)
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeTriple {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub subx: Box<dyn IRNode>,
    pub suby: Box<dyn IRNode>,
    pub subz: Box<dyn IRNode>,
}

impl IRNode for IRNodeTriple {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        3
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        if matches!(self.inst, Bytecode::IRIF | Bytecode::IRIFR) {
            // WP-R6 (IF/IFR lowering): splice-exit placeholders inside the
            // compiled branches are already in subtree-local coordinates
            // (compile_if shifted its two branch sub-buffers); shift the
            // window recorded during the subtree's compilation by the base
            // at which it is appended here.
            let mark = splice_jumps_mark();
            // C9: relocation regions recorded while the subtree compiles get
            // the same re-base at buf.len().
            let region_mark = crate::ir::c9_region_mark();
            let codes = compile_triple(self.inst, &self.subx, &self.suby, &self.subz)?
                .expect("IRIF/IRIFR lowers through compile_triple");
            let win = splice_jumps_window(&mark);
            let regions = crate::ir::c9_region_drain(region_mark);
            splice_jumps_shift(&win, buf.len());
            crate::ir::c9_region_fold(regions, buf.len());
            buf.extend(codes);
            return Ok(());
        }
        self.subx.codegen_into(buf)?;
        self.suby.codegen_into(buf)?;
        self.subz.codegen_into(buf)?;
        buf.push(self.bytecode());
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        Ok(iter::once(self.bytecode())
            .chain(self.subx.serialize()?)
            .chain(self.suby.serialize()?)
            .chain(self.subz.serialize()?)
            .collect())
    }
    fn print(&self) -> String {
        let subxstr = self.subx.print();
        let subystr = self.suby.print();
        let subzstr = self.subz.print();
        format!("{:?} {} {} {}", self.inst, subxstr, subystr, subzstr)
    }
}

/*************************************/

#[derive(Debug, Clone)]
pub struct IRNodeQuad {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub subx: Box<dyn IRNode>,
    pub suby: Box<dyn IRNode>,
    pub subz: Box<dyn IRNode>,
    pub subw: Box<dyn IRNode>,
}

impl IRNode for IRNodeQuad {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        4
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        self.subx.codegen_into(buf)?;
        self.suby.codegen_into(buf)?;
        self.subz.codegen_into(buf)?;
        self.subw.codegen_into(buf)?;
        buf.push(self.bytecode());
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        Ok(iter::once(self.bytecode())
            .chain(self.subx.serialize()?)
            .chain(self.suby.serialize()?)
            .chain(self.subz.serialize()?)
            .chain(self.subw.serialize()?)
            .collect())
    }
    fn print(&self) -> String {
        let subxstr = self.subx.print();
        let subystr = self.suby.print();
        let subzstr = self.subz.print();
        let subwstr = self.subw.print();
        format!(
            "{:?} {} {} {} {}",
            self.inst, subxstr, subystr, subzstr, subwstr
        )
    }
}

/*************************************/

#[derive(Debug, Clone)]
pub struct IRNodeQuint {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub suba: Box<dyn IRNode>,
    pub subb: Box<dyn IRNode>,
    pub subc: Box<dyn IRNode>,
    pub subd: Box<dyn IRNode>,
    pub sube: Box<dyn IRNode>,
}

impl IRNode for IRNodeQuint {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        5
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        self.suba.codegen_into(buf)?;
        self.subb.codegen_into(buf)?;
        self.subc.codegen_into(buf)?;
        self.subd.codegen_into(buf)?;
        self.sube.codegen_into(buf)?;
        buf.push(self.bytecode());
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        Ok(iter::once(self.bytecode())
            .chain(self.suba.serialize()?)
            .chain(self.subb.serialize()?)
            .chain(self.subc.serialize()?)
            .chain(self.subd.serialize()?)
            .chain(self.sube.serialize()?)
            .collect())
    }
    fn print(&self) -> String {
        let substrs = [
            self.suba.print(),
            self.subb.print(),
            self.subc.print(),
            self.subd.print(),
            self.sube.print(),
        ];
        format!(
            "{:?} {} {} {} {} {}",
            self.inst, substrs[0], substrs[1], substrs[2], substrs[3], substrs[4]
        )
    }
}

/*************************************/

#[derive(Debug, Clone)]
pub struct IRNodeParam1Single {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: u8,
    pub subx: Box<dyn IRNode>,
}

impl IRNode for IRNodeParam1Single {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        1
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        self.subx.codegen_into(buf)?;
        buf.push(self.bytecode());
        buf.push(self.para);
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        Ok(iter::once(self.bytecode())
            .chain([self.para])
            .chain(self.subx.serialize()?)
            .collect())
    }
    fn print(&self) -> String {
        let substr = self.subx.print();
        format!("{:?} {} {}", self.inst, self.para, substr)
    }
}

pub(crate) fn validate_param1_multi_arity(
    inst: Bytecode,
    para: u8,
    hrtv: bool,
    argc: usize,
) -> VmrtErr {
    if !is_fin_family(inst) {
        return Ok(());
    }
    let spec = fin_spec_lookup(inst, para)?;
    let expected_argc = spec.argc()? as usize;
    if expected_argc != argc {
        return itr_err_fmt!(
            InstInvalid,
            "FIN IR argc mismatch: expected {} got {} for {:?}",
            expected_argc,
            argc,
            inst
        );
    }
    if !hrtv {
        return itr_err_fmt!(
            InstInvalid,
            "FIN IR return flag mismatch: expected hrtv=true for {:?}",
            inst
        );
    }
    Ok(())
}

#[cfg(feature = "syntax")]
fn validate_param1_multi_node(
    inst: Bytecode,
    para: u8,
    hrtv: bool,
    args: &[&dyn IRNode],
) -> VmrtErr {
    validate_param1_multi_arity(inst, para, hrtv, args.len())?;
    if !is_fin_family(inst) {
        return Ok(());
    }
    for arg in args {
        if arg.as_any().downcast_ref::<IRNodeTopStackValue>().is_some() {
            return itr_err_fmt!(
                InstInvalid,
                "FIN IR arg cannot be codegen-only TopStackValue"
            );
        }
        if !arg.hasretval() {
            return itr_err_fmt!(InstInvalid, "FIN IR arg must have a return value");
        }
    }
    Ok(())
}

#[cfg(feature = "syntax")]
fn codegen_param1_multi_into(
    buf: &mut Vec<u8>,
    inst: Bytecode,
    para: u8,
    hrtv: bool,
    args: &[&dyn IRNode],
) -> VmrtRes<()> {
    validate_param1_multi_node(inst, para, hrtv, args)?;
    for arg in args {
        arg.codegen_into(buf)?;
    }
    buf.push(inst as u8);
    buf.push(para);
    Ok(())
}

#[cfg(feature = "syntax")]
fn serialize_param1_multi(
    inst: Bytecode,
    para: u8,
    hrtv: bool,
    args: &[&dyn IRNode],
    invariant_name: &str,
) -> VmrtRes<Vec<u8>> {
    if let Err(e) = validate_param1_multi_node(inst, para, hrtv, args) {
        panic!("{} serialize invariant: {}", invariant_name, e.1);
    }
    let mut out = Vec::new();
    out.push(inst as u8);
    out.push(para);
    for arg in args {
        out.extend(arg.serialize()?);
    }
    Ok(out)
}

fn print_param1_multi(inst: Bytecode, para: u8, args: &[&dyn IRNode]) -> String {
    let mut out = format!("{:?} {}", inst, para);
    for arg in args {
        out.push(' ');
        out.push_str(&arg.print());
    }
    out
}

pub(crate) struct Param1MultiParts<'a> {
    pub inst: Bytecode,
    pub para: u8,
    pub args: Vec<&'a dyn IRNode>,
}

pub(crate) fn param1_multi_parts<'a>(node: &'a dyn IRNode) -> Option<Param1MultiParts<'a>> {
    if let Some(n) = node.as_any().downcast_ref::<IRNodeParam1Double>() {
        return Some(Param1MultiParts {
            inst: n.inst,
            para: n.para,
            args: vec![&*n.subx, &*n.suby],
        });
    }
    if let Some(n) = node.as_any().downcast_ref::<IRNodeParam1Triple>() {
        return Some(Param1MultiParts {
            inst: n.inst,
            para: n.para,
            args: vec![&*n.subx, &*n.suby, &*n.subz],
        });
    }
    if let Some(n) = node.as_any().downcast_ref::<IRNodeParam1Quad>() {
        return Some(Param1MultiParts {
            inst: n.inst,
            para: n.para,
            args: vec![&*n.subx, &*n.suby, &*n.subz, &*n.subw],
        });
    }
    None
}

#[cfg(feature = "syntax")]
pub(crate) fn build_param1_multi_node(
    hrtv: bool,
    inst: Bytecode,
    para: u8,
    argvs: Vec<Box<dyn IRNode>>,
) -> VmrtRes<Box<dyn IRNode>> {
    {
        let args = argvs
            .iter()
            .map(|n| &**n as &dyn IRNode)
            .collect::<Vec<_>>();
        validate_param1_multi_node(inst, para, hrtv, &args)?;
    }
    let argc = argvs.len();
    let mut argvs = argvs.into_iter();
    let node: Box<dyn IRNode> = match argc {
        2 => Box::new(IRNodeParam1Double {
            hrtv,
            inst,
            para,
            subx: argvs.next().unwrap(),
            suby: argvs.next().unwrap(),
        }),
        3 => Box::new(IRNodeParam1Triple {
            hrtv,
            inst,
            para,
            subx: argvs.next().unwrap(),
            suby: argvs.next().unwrap(),
            subz: argvs.next().unwrap(),
        }),
        4 => Box::new(IRNodeParam1Quad {
            hrtv,
            inst,
            para,
            subx: argvs.next().unwrap(),
            suby: argvs.next().unwrap(),
            subz: argvs.next().unwrap(),
            subw: argvs.next().unwrap(),
        }),
        _ => {
            return itr_err_fmt!(
                InstInvalid,
                "invalid param1 multi IR node argc {} for {:?}",
                argc,
                inst
            )
        }
    };
    Ok(node)
}

#[derive(Debug, Clone)]
pub struct IRNodeParam1Double {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: u8,
    pub subx: Box<dyn IRNode>,
    pub suby: Box<dyn IRNode>,
}

impl IRNode for IRNodeParam1Double {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        2
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        codegen_param1_multi_into(
            buf,
            self.inst,
            self.para,
            self.hrtv,
            &[&*self.subx, &*self.suby],
        )
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        serialize_param1_multi(
            self.inst,
            self.para,
            self.hrtv,
            &[&*self.subx, &*self.suby],
            "IRNodeParam1Double",
        )
    }
    fn print(&self) -> String {
        print_param1_multi(self.inst, self.para, &[&*self.subx, &*self.suby])
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeParam1Triple {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: u8,
    pub subx: Box<dyn IRNode>,
    pub suby: Box<dyn IRNode>,
    pub subz: Box<dyn IRNode>,
}

impl IRNode for IRNodeParam1Triple {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        3
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        codegen_param1_multi_into(
            buf,
            self.inst,
            self.para,
            self.hrtv,
            &[&*self.subx, &*self.suby, &*self.subz],
        )
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        serialize_param1_multi(
            self.inst,
            self.para,
            self.hrtv,
            &[&*self.subx, &*self.suby, &*self.subz],
            "IRNodeParam1Triple",
        )
    }
    fn print(&self) -> String {
        print_param1_multi(
            self.inst,
            self.para,
            &[&*self.subx, &*self.suby, &*self.subz],
        )
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeParam1Quad {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: u8,
    pub subx: Box<dyn IRNode>,
    pub suby: Box<dyn IRNode>,
    pub subz: Box<dyn IRNode>,
    pub subw: Box<dyn IRNode>,
}

impl IRNode for IRNodeParam1Quad {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        4
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        codegen_param1_multi_into(
            buf,
            self.inst,
            self.para,
            self.hrtv,
            &[&*self.subx, &*self.suby, &*self.subz, &*self.subw],
        )
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        serialize_param1_multi(
            self.inst,
            self.para,
            self.hrtv,
            &[&*self.subx, &*self.suby, &*self.subz, &*self.subw],
            "IRNodeParam1Quad",
        )
    }
    fn print(&self) -> String {
        print_param1_multi(
            self.inst,
            self.para,
            &[&*self.subx, &*self.suby, &*self.subz, &*self.subw],
        )
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeParam2Single {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: [u8; 2],
    pub subx: Box<dyn IRNode>,
}

impl IRNode for IRNodeParam2Single {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        1
    }
    fn hasretval(&self) -> bool {
        self.hrtv
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        self.subx.codegen_into(buf)?;
        buf.push(self.bytecode());
        buf.extend_from_slice(&self.para);
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        Ok(iter::once(self.bytecode())
            .chain(self.para)
            .chain(self.subx.serialize()?)
            .collect())
    }
    fn print(&self) -> String {
        let parastr = hex::encode(self.para);
        let substr = self.subx.print();
        format!("{:?} 0x{} {}", self.inst, parastr, substr)
    }
}

/*************************************/

#[derive(Default, Debug, Clone)]
pub struct IRNodeBytecodes {
    pub codes: Vec<u8>,
}

impl IRNode for IRNodeBytecodes {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        0
    }
    fn hasretval(&self) -> bool {
        false
    }
    fn bytecode(&self) -> u8 {
        IRBYTECODE as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen(&self) -> VmrtRes<Vec<u8>> {
        // Codegen is a pure splice; `verify_ir_runtime_safe_bytecodes` / `IRNodeBytecodes::new`
        // gate the final composed stream, keeping unchecked conversion distinct from runtime rejection.
        Ok(self.codes.clone())
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        buf.extend_from_slice(&self.codes);
        Ok(())
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        // Deliberate panic: a truncated serialize would silently drop trailing instructions and
        // change program semantics. All construction paths enforce the length before this point.
        if self.codes.len() > u16::MAX as usize {
            panic!(
                "IRNodeBytecodes payload too long ({} bytes)",
                self.codes.len()
            );
        }
        Ok(iter::once(IRBYTECODE as u8)
            .chain((self.codes.len() as u16).to_be_bytes())
            .chain(self.codes.clone())
            .collect::<Vec<_>>())
    }
    fn print(&self) -> String {
        let codes = format!("0x{}", hex::encode(&self.codes));
        format!("bytecode {{ {} }}", codes)
    }
}

impl IRNodeBytecodes {
    /// Build a new `IRNodeBytecodes` from a verified runtime-shaped payload; rejects oversized or
    /// IR-only / absolute-jump / misaligned payloads. Recommended for in-process builders (parser uses `Default`).
    pub fn new(codes: Vec<u8>) -> VmrtRes<Self> {
        if codes.len() > u16::MAX as usize {
            return itr_err_fmt!(CompileError, "IRNodeBytecodes payload too long");
        }
        verify_ir_bytecode_stream_fragment(&codes)?;
        Ok(Self { codes })
    }
}

/*************************************/

#[derive(Debug, Clone)]
pub struct IRNodeArray {
    pub subs: Vec<Box<dyn IRNode>>,
    pub inst: Bytecode,
}

impl Default for IRNodeArray {
    fn default() -> Self {
        Self::new_list()
    }
}

impl std::ops::Deref for IRNodeArray {
    type Target = Vec<Box<dyn IRNode>>;
    fn deref(&self) -> &Vec<Box<dyn IRNode>> {
        &self.subs
    }
}

impl std::ops::DerefMut for IRNodeArray {
    fn deref_mut(&mut self) -> &mut Vec<Box<dyn IRNode>> {
        &mut self.subs
    }
}

impl IRNode for IRNodeArray {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn subs(&self) -> usize {
        self.subs.len()
    }
    fn hasretval(&self) -> bool {
        // I-4 return-value contract: IRBLOCK never yields a value (pops children), IRBLOCKR
        // yields the last child's value, IRLIST yields its last child's value if it has one.
        match self.inst {
            Bytecode::IRBLOCK => false,
            _ => match self.subs.last() {
                None => false,
                Some(s) => s.hasretval(),
            },
        }
    }
    fn bytecode(&self) -> u8 {
        self.inst as u8
    }

    #[cfg(feature = "syntax")]
    fn codegen(&self) -> VmrtRes<Vec<u8>> {
        match self.inst {
            Bytecode::IRLIST => compile_list(&self.subs),
            Bytecode::IRBLOCK | Bytecode::IRBLOCKR => compile_block(self.inst, &self.subs),
            _ => errf!("IRNodeArray: invalid opcode {:?}", self.inst).map_ire(InstInvalid),
        }
    }

    #[cfg(feature = "syntax")]
    fn codegen_into(&self, buf: &mut Vec<u8>) -> VmrtRes<()> {
        match self.inst {
            Bytecode::IRLIST => compile_list_into(&self.subs, buf),
            Bytecode::IRBLOCK | Bytecode::IRBLOCKR => {
                compile_block_into(self.inst, &self.subs, buf)
            }
            _ => errf!("IRNodeArray: invalid opcode {:?}", self.inst).map_ire(InstInvalid),
        }
    }

    #[cfg(feature = "syntax")]
    fn serialize(&self) -> VmrtRes<Vec<u8>> {
        // I-5: serialization is not a 1:1 mirror of construction — elided children (IRNodeEmpty) vanish and
        // `count` is recomputed. Visible count must fit u16; panic rather than emit a truncated prefix.
        let count = self
            .subs
            .iter()
            .filter(|a| !a.is_serialization_elided())
            .count();
        if count > u16::MAX as usize {
            panic!(
                "IRNodeArray length overflow: {} children serialize to {} stripped",
                self.subs.len(),
                count
            );
        }
        let mut children_bytes: Vec<u8> = Vec::new();
        for a in &self.subs {
            if a.is_serialization_elided() {
                continue;
            }
            let mut b = a.serialize()?;
            if b.is_empty() {
                panic!(
                    "IRNodeArray child {:?} serialized to empty bytes without explicit elision",
                    a.bytecode()
                );
            }
            children_bytes.append(&mut b);
        }
        let mut bytes = iter::once(self.inst as u8)
            .chain((count as u16).to_be_bytes())
            .collect::<Vec<_>>();
        bytes.append(&mut children_bytes);
        Ok(bytes)
    }
    fn print(&self) -> String {
        let num = self.subs.len();
        if num == 0 {
            return format!("{:?} {}:", self.inst, num);
        }
        let mut buf = format!("{:?} {}:\n", self.inst, num);
        for a in &self.subs {
            buf.push_str(&a.print());
            buf.push('\n');
        }
        buf.pop();
        buf
    }
}

impl IRNodeArray {
    pub fn new_list() -> Self {
        Self {
            subs: vec![],
            inst: Bytecode::IRLIST,
        }
    }
    pub fn new_block() -> Self {
        Self {
            subs: vec![],
            inst: Bytecode::IRBLOCK,
        }
    }
    pub fn new_block_expr() -> Self {
        Self {
            subs: vec![],
            inst: Bytecode::IRBLOCKR,
        }
    }
    pub fn with_opcode(inst: Bytecode) -> Self {
        Self { subs: vec![], inst }
    }
    pub fn with_capacity(n: usize, inst: Bytecode) -> Ret<Self> {
        if n > u16::MAX as usize {
            return errf!("IRNodeArray length cannot exceed {}", u16::MAX);
        }
        Ok(Self {
            subs: Vec::with_capacity(n),
            inst,
        })
    }
    pub fn from_vec(subs: Vec<Box<dyn IRNode>>, inst: Bytecode) -> Ret<Self> {
        if subs.len() > u16::MAX as usize {
            return errf!("IRNodeArray length cannot exceed {}", u16::MAX);
        }
        Ok(Self { subs, inst })
    }
    pub fn into_vec(self) -> Vec<Box<dyn IRNode>> {
        self.subs
    }
    pub fn into_one(mut self) -> Box<dyn IRNode> {
        self.subs.pop().unwrap()
    }
    pub fn set_inst(&mut self, inst: Bytecode) {
        self.inst = inst;
    }
}

#[cfg(all(test, feature = "syntax"))]
mod serialize_err_tests {
    //! WP2 F2.11: `IRNode::serialize` returns Err instead of panicking —
    //! malformed serialization surfaces through the compile error channel.

    use super::*;

    /// The codegen-only top-stack-value node reports through the error
    /// channel (previously a bare `panic!`).
    #[test]
    fn serialize_returns_err_for_codegen_only_node() {
        let node = IRNodeTopStackValue {};
        let err = node
            .serialize()
            .expect_err("codegen-only node must not serialize");
        assert!(
            err.to_string()
                .contains("codegen-only and cannot be serialized"),
            "{err}"
        );
    }

    /// The splice body's length-overflow defense rides the same channel:
    /// a body with more than u16::MAX visible children errors instead of
    /// panicking (the old law panicked rather than emit a truncated
    /// prefix — the truncation is still refused, now as a value).
    #[test]
    fn splice_body_serialize_reports_overflow_as_err() {
        let subs: Vec<Box<dyn IRNode>> = (0..(u16::MAX as usize + 1))
            .map(|_| Box::new(IRNodeBytecodes { codes: vec![1, 2, 3] }) as Box<dyn IRNode>)
            .collect();
        let body = IRNodeSpliceBody {
            subs,
            inst: Bytecode::IRBLOCK,
            ctx: Rc::new(std::cell::RefCell::new(SpliceExitCtx::default())),
            tail_get: None,
        };
        let err = body
            .serialize()
            .expect_err("overflowing splice body must refuse to serialize");
        assert!(
            err.to_string().contains("IRNodeSpliceBody length overflow"),
            "{err}"
        );
    }

    /// Sanity: a normal splice body still serializes (the error path must
    /// not change the happy-path bytes).
    #[test]
    fn splice_body_serialize_happy_path_unchanged() {
        let subs: Vec<Box<dyn IRNode>> = vec![Box::new(IRNodeBytecodes { codes: vec![9] })];
        let body = IRNodeSpliceBody {
            subs,
            inst: Bytecode::IRBLOCK,
            ctx: Rc::new(std::cell::RefCell::new(SpliceExitCtx::default())),
            tail_get: None,
        };
        let bytes = body.serialize().expect("normal splice body serializes");
        assert_eq!(bytes[0], Bytecode::IRBLOCK as u8);
        assert_eq!(&bytes[1..3], &1u16.to_be_bytes());
        assert_eq!(bytes[3], IRBYTECODE as u8);
        // IRNodeBytecodes: [opcode][len u16][payload]
        assert_eq!(&bytes[4..6], &1u16.to_be_bytes());
        assert_eq!(bytes[6], 9);
    }
}
