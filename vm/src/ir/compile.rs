type IRNRef<'a> = &'a Box<dyn IRNode>;

// (u16::MAX/2 - jpl as u16).into();
const JMP_INST_LEN: usize = 3; //u8 + u16
const BLOCK_CODES_MAX_LEN: usize = i16::MAX as usize - JMP_INST_LEN - 64;

/********** WP-R6: splice exit patch list — cross-buffer coordinates **********/

thread_local! {
    /// The splice blocks currently being emitted, innermost last. A
    /// `JMPSL 0 0` placeholder recorded by an `IRNodeSpliceRet` lives in
    /// whatever buffer its codegen ran into; when such a sub-buffer (a while
    /// body, an if branch) is spliced into its parent, every placeholder
    /// recorded during that window must be shifted by the splice base so the
    /// enclosing `IRNodeSpliceBody` can backfill it in block-root
    /// coordinates.
    static ACTIVE_SPLICE_CTXS: std::cell::RefCell<Vec<std::rc::Rc<std::cell::RefCell<SpliceExitCtx>>>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Set when an active (early-return) splice block is serialized — the
    /// ircode backend checks it and rejects: the degraded early-return shape
    /// (slot + placeholder jumps) has no serializable IR form.
    static ACTIVE_SPLICE_SERIALIZED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn splice_body_active_push(ctx: &std::rc::Rc<std::cell::RefCell<SpliceExitCtx>>) {
    ACTIVE_SPLICE_CTXS.with(|s| s.borrow_mut().push(ctx.clone()));
}

fn splice_body_active_pop() {
    ACTIVE_SPLICE_CTXS.with(|s| {
        s.borrow_mut().pop();
    });
}

fn mark_active_splice_serialized() {
    ACTIVE_SPLICE_SERIALIZED.with(|f| f.set(true));
}

pub fn take_active_splice_serialized() -> bool {
    ACTIVE_SPLICE_SERIALIZED.with(|f| f.replace(false))
}

/// Snapshot of the pending-placeholder water level of every active splice
/// block (same order as the active stack).
fn splice_jumps_mark() -> Vec<usize> {
    ACTIVE_SPLICE_CTXS.with(|s| s.borrow().iter().map(|c| c.borrow().jumps.len()).collect())
}

/// Close a window opened by `splice_jumps_mark` before any further
/// placeholder is recorded: bounds the placeholders recorded in between.
fn splice_jumps_window(start: &[usize]) -> Vec<(usize, usize)> {
    ACTIVE_SPLICE_CTXS.with(|s| {
        let stack = s.borrow();
        stack
            .iter()
            .zip(start.iter())
            .map(|(c, &st)| (st, c.borrow().jumps.len()))
            .collect()
    })
}

/// Shift the placeholders recorded inside the window by `base` (the offset
/// at which the sub-buffer they live in is spliced into its parent).
fn splice_jumps_shift(window: &[(usize, usize)], base: usize) {
    ACTIVE_SPLICE_CTXS.with(|s| {
        let stack = s.borrow();
        for (c, &(start, end)) in stack.iter().zip(window.iter()) {
            for j in &mut c.borrow_mut().jumps[start..end] {
                *j += base;
            }
        }
    });
}

/// Lower a spliced block inside a while body: same active-path emission as
/// `IRNodeSpliceBody::codegen_into` but every sub goes through
/// `lower_in_loop`, so the block's own break/continue still target the
/// enclosing while (the splice exit patch list is orthogonal to the loop
/// patch — "IRNodeSpliceRet is a non-leaf and passes through loop lowering automatically").
fn lower_splice_body_in_loop(
    body: &IRNodeSpliceBody,
    buf: &mut Vec<u8>,
    patch: &mut LoopPatch,
) -> VmrtErr {
    // Both modes go through the loop-lowering emission (each sub through
    // `lower_in_loop`): a PassThrough block behaves exactly like the plain
    // IRNodeArray it replaced (byte-identical), an early-return block
    // additionally backfills its exit patch list at the block tail.
    splice_body_active_push(&body.ctx);
    let res = body.emit_active_with(buf, |node, buf| lower_in_loop(node, buf, patch));
    splice_body_active_pop();
    res
}

fn is_stmt_block(n: IRNRef) -> bool {
    // Statement blocks (IRBLOCK) discard their own children's return values; look through
    // IRNodeWrapOne so wrapped blocks are recognized, else compile_while/if would double-POP.
    if let Some(wrap) = n.as_any().downcast_ref::<IRNodeWrapOne>() {
        return is_stmt_block(&wrap.node);
    }
    if let Some(arr) = n.as_any().downcast_ref::<IRNodeArray>() {
        return arr.inst == Bytecode::IRBLOCK;
    }
    false
}

fn compile_block_into(inst: Bytecode, list: &[Box<dyn IRNode>], codes: &mut Vec<u8>) -> VmrtErr {
    let is_expr = inst == Bytecode::IRBLOCKR;
    if is_expr {
        match list.last() {
            None => return itr_err_fmt!(CompileError, "block expression cannot be empty"),
            Some(last) if !last.hasretval() => {
                return itr_err_fmt!(CompileError, "block expression must return a value")
            }
            _ => {}
        }
    }
    for (idx, one) in list.iter().enumerate() {
        one.codegen_into(codes)?;
        if one.hasretval() {
            if is_expr && idx + 1 == list.len() {
                continue;
            }
            codes.push(POP as u8);
        }
    }
    Ok(())
}

fn compile_block(inst: Bytecode, list: &[Box<dyn IRNode>]) -> VmrtRes<Vec<u8>> {
    let mut codes = Vec::new();
    compile_block_into(inst, list, &mut codes)?;
    Ok(codes)
}

fn compile_list_into(list: &[Box<dyn IRNode>], codes: &mut Vec<u8>) -> VmrtErr {
    // Defense in depth: re-check tail PACK invariants (item count, no zero, PACKMAP parity)
    // for in-process IR construction paths that bypass `parse_ir_node_must`.
    validate_irlist_stack_tail(list)?;
    for one in list {
        one.codegen_into(codes)?;
    }
    Ok(())
}

fn compile_list(list: &[Box<dyn IRNode>]) -> VmrtRes<Vec<u8>> {
    let mut codes = Vec::new();
    compile_list_into(list, &mut codes)?;
    Ok(codes)
}

fn compile_double(btcd: Bytecode, x: IRNRef, y: IRNRef) -> VmrtRes<Option<Vec<u8>>> {
    // I-12: IRWHILE must stay in IRNodeDouble shape (subx=cond, suby=body); fail loud otherwise.
    Ok(match btcd {
        IRWHILE => Some(compile_while(x, y)?),
        _ => None,
    })
}

/********** Patch-list loop lowering **********/

/// Unresolved jump-slot positions for one while-loop scope; `LoopPatch::resolve` writes the
/// final i16 displacements once layout is known. See `compile_while` for the layout diagram.
#[derive(Default)]
struct LoopPatch {
    breaks: Vec<usize>,    // body-offsets of the i16 displacement byte
    continues: Vec<usize>, // same, for continue targets
}

impl LoopPatch {
    /// Emit a `JMPSL 0 0` and record the displacement slot.
    fn emit_jump(&mut self, ctrl: Bytecode, body: &mut Vec<u8>) {
        body.push(JMPSL as u8);
        let slot = body.len(); // points at the i16 high byte
        body.push(0);
        body.push(0);
        match ctrl {
            IRBREAK => self.breaks.push(slot),
            IRCONTINUE => self.continues.push(slot),
            _ => unreachable!(),
        }
    }

    /// Shift all patch-slot values by `delta` (used when a sub-buffer is appended at a non-zero base).
    fn shift(&mut self, delta: usize) {
        for slot in self.breaks.iter_mut() {
            *slot += delta;
        }
        for slot in self.continues.iter_mut() {
            *slot += delta;
        }
    }

    /// Write the final i16 displacement into every recorded slot. Layout: `[cond][BRSLN +body_l][body][JMPSL -alls_l]`
    /// with `body_start = cond_len + JIL`; offsets are relative to `slot+2` (the `pc` after reading the i16).
    fn resolve(&self, body: &mut [u8], cond_len: usize) -> VmrtErr {
        const JIL: usize = JMP_INST_LEN;
        let body_len = body.len();
        for &slot in &self.breaks {
            // target = body_len + JIL (just past the trailing JMPSL);
            //         pc = slot + 2  (after the i16 is consumed);
            let offset = (body_len + JIL) as i32 - (slot as i32 + 2);
            write_i16_offset(body, slot, offset, "break")?;
        }
        for &slot in &self.continues {
            // target = 0 (start of cond) in absolute coordinates;
            //         absolute pc = cond_len + JIL + slot + 2;
            let pc_abs = cond_len as i32 + JIL as i32 + slot as i32 + 2;
            let offset = -pc_abs;
            write_i16_offset(body, slot, offset, "continue")?;
        }
        Ok(())
    }
}

fn write_i16_offset(buf: &mut [u8], slot: usize, offset: i32, label: &str) -> VmrtErr {
    if offset < i16::MIN as i32 || offset > i16::MAX as i32 {
        return itr_err_fmt!(
            CompileError,
            "while loop {} jump out of i16 range: {}",
            label,
            offset
        );
    }
    let bytes = (offset as i16).to_be_bytes();
    buf[slot] = bytes[0];
    buf[slot + 1] = bytes[1];
    Ok(())
}

/// Recursively lower `node`, intercepting IRBREAK/IRCONTINUE leaves as JMPSL placeholders
/// tracked by `patch`. Nested IRWHILE opens its own patch scope, so inner breaks target it.
fn lower_in_loop(node: &dyn IRNode, body: &mut Vec<u8>, patch: &mut LoopPatch) -> VmrtErr {
    // Look through wrap: the wrap is a print-time aid.
    if let Some(wrap) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return lower_in_loop(&*wrap.node, body, patch);
    }
    // WP-R6: a spliced block inside the loop body — emit through the splice
    // exit lowering so its early returns target the splice block tail while
    // its break/continue keep targeting this loop (orthogonal patch lists).
    if let Some(sp) = node.as_any().downcast_ref::<IRNodeSpliceBody>() {
        return lower_splice_body_in_loop(sp, body, patch);
    }
    // Leaf IRBREAK / IRCONTINUE → JMPSL placeholder.
    if let Some(leaf) = node.as_any().downcast_ref::<IRNodeLeaf>()
        && matches!(leaf.inst, IRBREAK | IRCONTINUE) {
            patch.emit_jump(leaf.inst, body);
            return Ok(());
        }
    // Container arrays: walk children. Mirrors compile_block_into /
    // compile_list_into but threads the patch list.
    if let Some(arr) = node.as_any().downcast_ref::<IRNodeArray>() {
        return lower_array_in_loop(arr, body, patch);
    }
    // IRIF (statement if): lower each branch with the same patch list. IRIFR (expression if)
    // falls through to default codegen — break/continue are invalid in expression contexts.
    if let Some(tri) = node.as_any().downcast_ref::<IRNodeTriple>()
        && tri.inst == IRIF {
            return lower_stmt_if_in_loop(tri, body, patch);
        }
    // Nested IRWHILE: opens its own scope, so delegate to regular codegen.
    if let Some(dbl) = node.as_any().downcast_ref::<IRNodeDouble>()
        && dbl.inst == IRWHILE {
            return dbl.codegen_into(body);
        }
    // Everything else: regular codegen. The sub-tree cannot contain a
    // surface-language break/continue.
    node.codegen_into(body)
}

fn lower_array_in_loop(arr: &IRNodeArray, body: &mut Vec<u8>, patch: &mut LoopPatch) -> VmrtErr {
    match arr.inst {
        IRLIST => {
            validate_irlist_stack_tail(&arr.subs)?;
            for one in &arr.subs {
                lower_in_loop(&**one, body, patch)?;
            }
            Ok(())
        }
        IRBLOCK | IRBLOCKR => {
            let is_expr = arr.inst == IRBLOCKR;
            if is_expr {
                match arr.subs.last() {
                    None => return itr_err_fmt!(CompileError, "block expression cannot be empty"),
                    Some(last) if !last.hasretval() => {
                        return itr_err_fmt!(CompileError, "block expression must return a value")
                    }
                    _ => {}
                }
            }
            for (idx, one) in arr.subs.iter().enumerate() {
                lower_in_loop(&**one, body, patch)?;
                if one.hasretval() {
                    if is_expr && idx + 1 == arr.subs.len() {
                        continue;
                    }
                    body.push(POP as u8);
                }
            }
            Ok(())
        }
        _ => itr_err_fmt!(CompileError, "IRNodeArray: invalid opcode {:?}", arr.inst),
    }
}

/// Lower an IRIF (not IRIFR) inside a loop body: lower each branch into a temporary buffer
/// with its own patch scope, splice into the main `body`, then shift sub-patches into the outer patch.
fn lower_stmt_if_in_loop(
    tri: &IRNodeTriple,
    body: &mut Vec<u8>,
    outer_patch: &mut LoopPatch,
) -> VmrtErr {
    const JIL: usize = JMP_INST_LEN;

    let mut cond = Vec::new();
    tri.subx.codegen_into(&mut cond)?;

    // Lower then-branch with a sub-patch.
    // WP-R6: window over the splice exit placeholders recorded in the
    // branch sub-buffer (shifted to body coordinates after emit below).
    let splice_mark_then = splice_jumps_mark();
    let mut then_patch = LoopPatch::default();
    let mut then_br = Vec::new();
    lower_in_loop(&*tri.suby, &mut then_br, &mut then_patch)?;
    let splice_win_then = splice_jumps_window(&splice_mark_then);
    if tri.suby.hasretval() && !is_stmt_block(&tri.suby) {
        then_br.push(POP as u8);
    }

    // Lower else-branch with a sub-patch.
    let splice_mark_else = splice_jumps_mark();
    let mut else_patch = LoopPatch::default();
    let mut else_br = Vec::new();
    lower_in_loop(&*tri.subz, &mut else_br, &mut else_patch)?;
    let splice_win_else = splice_jumps_window(&splice_mark_else);
    if tri.subz.hasretval() && !is_stmt_block(&tri.subz) {
        else_br.push(POP as u8);
    }

    let else_exits = definitely_exits(tri.subz.as_ref());
    let else_br_start = body.len() + cond.len() + JIL;
    let skip_len = emit_if_branches(body, &cond, &else_br, &then_br, else_exits)?;
    let then_br_start = else_br_start + else_br.len() + skip_len;

    // Shift sub-patches to the global body coordinate and fold into outer.
    else_patch.shift(else_br_start);
    then_patch.shift(then_br_start);
    outer_patch.breaks.extend(else_patch.breaks);
    outer_patch.breaks.extend(then_patch.breaks);
    outer_patch.continues.extend(else_patch.continues);
    outer_patch.continues.extend(then_patch.continues);
    // WP-R6: same for the splice exit placeholder windows.
    splice_jumps_shift(&splice_win_else, else_br_start);
    splice_jumps_shift(&splice_win_then, then_br_start);
    Ok(())
}

fn definitely_exits(node: &dyn IRNode) -> bool {
    use Bytecode::*;
    if let Some(wrap) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return definitely_exits(&*wrap.node);
    }
    // WP-R6: a statement-position (early) return exits the spliced block —
    // and the frame — on every path through it. The transparent value form
    // (WP-C branch/tail value) is not an exit.
    if let Some(sr) = node.as_any().downcast_ref::<IRNodeSpliceRet>() {
        if sr.early && sr.ctx.borrow().mode != SpliceRetMode::PassThrough {
            return true;
        }
        return definitely_exits(&*sr.node);
    }
    // CODE_CALL splices the frame (`prepare_splice` replaces codes and resets pc),
    // so the caller's following bytes do not run. Ordinary calls do resume.
    let op: Bytecode = std_mem_transmute!(node.bytecode());
    match op {
        RET | END | ERR | ABT | CODE_CALL => true,
        IRBLOCK | IRBLOCKR | IRLIST => node
            .as_any()
            .downcast_ref::<IRNodeArray>()
            .and_then(|arr| arr.subs.last())
            .is_some_and(|last| definitely_exits(&**last)),
        IRIF | IRIFR => node
            .as_any()
            .downcast_ref::<IRNodeTriple>()
            .is_some_and(|ifn| definitely_exits(&*ifn.suby) && definitely_exits(&*ifn.subz)),
        _ => false,
    }
}

/// `cond | BRSL +else_span | else | [JMPSL +then_len if else can fall through] | then`.
/// The returned skip length is 0 when the jump is omitted.
fn emit_if_branches(
    out: &mut Vec<u8>,
    cond: &[u8],
    else_br: &[u8],
    then_br: &[u8],
    else_exits: bool,
) -> VmrtRes<usize> {
    const JIL: usize = JMP_INST_LEN;
    const MAXL: usize = BLOCK_CODES_MAX_LEN;
    let skip_len = if else_exits { 0 } else { JIL };
    let then_l = then_br.len();
    let else_l = else_br.len() + skip_len;
    if then_l > MAXL || else_l > MAXL {
        return itr_err_fmt!(CompileError, "compiled IR code is too long");
    }
    debug_assert!(then_l as i32 <= i16::MAX as i32);
    debug_assert!(else_l as i32 <= i16::MAX as i32);
    out.extend_from_slice(cond);
    out.push(BRSL as u8);
    out.extend_from_slice(&(else_l as i16).to_be_bytes());
    out.extend_from_slice(else_br);
    if skip_len != 0 {
        out.push(JMPSL as u8);
        out.extend_from_slice(&(then_l as i16).to_be_bytes());
    }
    out.extend_from_slice(then_br);
    Ok(skip_len)
}

fn compile_while(x: IRNRef, y: IRNRef) -> VmrtRes<Vec<u8>> {
    const JIL: usize = JMP_INST_LEN;
    const MAXL: usize = BLOCK_CODES_MAX_LEN;

    // Lower condition as a regular sub-expression.
    let mut cond = Vec::new();
    x.codegen_into(&mut cond)?;

    // Lower the body through the patch-list lowering, which intercepts any
    // IRBREAK/IRCONTINUE as JMPSL placeholders.
    // WP-R6: window over the splice exit placeholders recorded while the
    // body sub-buffer is compiled — they must be shifted to codes coordinates
    // when the body is spliced in below.
    let splice_mark = splice_jumps_mark();
    let mut patch = LoopPatch::default();
    let mut body = Vec::new();
    lower_in_loop(&**y, &mut body, &mut patch)?;
    let splice_win = splice_jumps_window(&splice_mark);

    // IRBLOCK already discards return values internally. Only append POP
    // when the body is NOT a statement block container.
    if y.hasretval() && !is_stmt_block(y) {
        body.push(POP as u8);
    }

    // Resolve patches now that the final body length is known.
    patch.resolve(&mut body, cond.len())?;

    // body_l = body (with trailing break-jumping JMPSLs) + JIL; alls_l = body_l + cond + JIL (BRSLN).
    let body_l = body.len() + JIL;
    let alls_l = body_l + cond.len() + JIL;

    if body_l > MAXL || alls_l > MAXL {
        return itr_err_fmt!(CompileError, "compiled IR code is too long");
    }

    debug_assert!(alls_l as i32 <= i16::MAX as i32);
    debug_assert!(body_l as i32 <= i16::MAX as i32);

    // Emit the loop frame. The body sub-buffer is spliced in at
    // cond.len() + BRSL opcode + i16 displacement — shift the window of
    // splice exit placeholders recorded inside it to codes coordinates.
    let mut codes = Vec::with_capacity(cond.len() + 1 + 2 + body.len() + 1 + 2);
    codes.extend_from_slice(&cond);
    codes.push(BRSLN as u8);
    codes.extend_from_slice(&(body_l as i16).to_be_bytes());
    splice_jumps_shift(&splice_win, codes.len());
    codes.extend_from_slice(&body);
    codes.push(JMPSL as u8);
    codes.extend_from_slice(&(-(alls_l as i16)).to_be_bytes());
    Ok(codes)
}

/**************************************************/

fn compile_triple(btcd: Bytecode, x: IRNRef, y: IRNRef, z: IRNRef) -> VmrtRes<Option<Vec<u8>>> {
    Ok(match btcd {
        IRIF | IRIFR => Some(compile_if(btcd, x, y, z)?),
        _ => None,
    })
}

fn compile_if(btcd: Bytecode, x: IRNRef, y: IRNRef, z: IRNRef) -> VmrtRes<Vec<u8>> {
    const JIL: usize = JMP_INST_LEN;
    let mut cond = Vec::new();
    x.codegen_into(&mut cond)?;
    // WP-R6: window over the splice exit placeholders recorded in each
    // branch sub-buffer — shifted to codes coordinates when emit_if_branches
    // splices the branches in.
    let splice_mark_then = splice_jumps_mark();
    let mut if_br = Vec::new();
    y.codegen_into(&mut if_br)?;
    let splice_win_then = splice_jumps_window(&splice_mark_then);
    let is_expr = btcd == Bytecode::IRIFR;
    if is_expr && !y.hasretval() {
        return itr_err_fmt!(CompileError, "if expression branch must return a value");
    }
    // IRBLOCK already discards return values internally.
    if !is_expr && y.hasretval() && !is_stmt_block(y) {
        if_br.push(POP as u8); // pop inst
    }
    let splice_mark_else = splice_jumps_mark();
    let mut el_br = Vec::new();
    z.codegen_into(&mut el_br)?;
    let splice_win_else = splice_jumps_window(&splice_mark_else);
    if is_expr && !z.hasretval() {
        return itr_err_fmt!(CompileError, "if expression branch must return a value");
    }
    if !is_expr && z.hasretval() && !is_stmt_block(z) {
        el_br.push(POP as u8); // pop inst
    }
    let else_exits = definitely_exits(z.as_ref());
    let skip_len = if else_exits { 0 } else { JIL };
    // Total emitted IR must fit the per-function code window for safe u16/i16 indexing;
    // surface CompileError here rather than a generic CodeTooLong from the runtime verifier.
    let total_len = cond
        .len()
        .checked_add(JIL) // BRSL
        .and_then(|n| n.checked_add(el_br.len()))
        .and_then(|n| n.checked_add(skip_len))
        .and_then(|n| n.checked_add(if_br.len()));
    match total_len {
        Some(n) if n <= u16::MAX as usize => {}
        _ => return itr_err_fmt!(CompileError, "compiled IR code is too long"),
    }
    let mut codes = Vec::new();
    // WP-R6: compute the branch splice bases with the same layout
    // emit_if_branches produces (`cond | BRSL +else_span | else | [skip] | then`)
    // and shift the placeholder windows before the buffers are appended.
    let else_base = cond.len() + JIL;
    let then_base = else_base + el_br.len() + skip_len;
    splice_jumps_shift(&splice_win_else, else_base);
    splice_jumps_shift(&splice_win_then, then_base);
    emit_if_branches(&mut codes, &cond, &el_br, &if_br, else_exits)?;
    Ok(codes)
}
