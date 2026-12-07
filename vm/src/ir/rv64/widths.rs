use super::*;

/// Extract a bytes literal from a node (PBUF/PBUFL payload, PNBUF → empty).
pub(crate) fn bytes_literal(node: &dyn IRNode) -> Option<Vec<u8>> {
    if let Some(leaf) = node.as_any().downcast_ref::<IRNodeLeaf>() {
        return matches!(leaf.inst, Bytecode::PNBUF).then(Vec::new);
    }
    let p = node.as_any().downcast_ref::<IRNodeParams>()?;
    match p.inst {
        Bytecode::PBUF => Some(p.para[1..].to_vec()),
        Bytecode::PBUFL => Some(p.para[2..].to_vec()),
        _ => None,
    }
}

pub(crate) fn lxop_inst(op: LxOp) -> Bytecode {
    match op {
        LxOp::Add => Bytecode::ADD,
        LxOp::Sub => Bytecode::SUB,
        LxOp::Mul => Bytecode::MUL,
        LxOp::Div => Bytecode::DIV,
    }
}

/* ------------------------------------------------------------------ */
/* Task-1 width model: the interpreter's dynamic uint widths, mirrored */
/* statically. `arithmetic_args2` (value/cast.rs) widens both sides of */
/* an integer binop to the wider one before computing; literals/casts  */
/* carry intrinsic widths; `byte()` is U8, `size()` U16, list length   */
/* U32, list elements U64.                                            */
/* ------------------------------------------------------------------ */

/// Max-join of two optional widths. `Some(1)` models a PURE-bool subtree
/// (comparisons, `!`/`&&`/`||`, `has_key`, bool literals — the interpreter
/// renders them as exactly one canonical 0/1 byte through `as bytes`);
/// mixing `Some(1)` with a real width, or anything with `None`, yields
/// `None` — a dynamically-widthed value the static model cannot pin.
pub(crate) fn widen2(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(1), Some(1)) => Some(1),
        (Some(x), Some(y)) if x > 1 && y > 1 => Some(x.max(y)),
        _ => None,
    }
}

/// Static uint width (bits) of an int-valued node. `slotw` carries the
/// per-slot joined widths from [`join_slot_widths`]; a missing entry reads
/// as None (no static width — the `as bytes` consumer rejects, arithmetic
/// keeps the legacy uniform-u64 behavior via the None/1 → 64 fallback).
/// Nil-guarded slots fault 71 before any width question matters.
pub(crate) fn node_int_width(
    node: &dyn IRNode,
    slot: &[SlotTy],
    slotw: &[Option<u32>],
    ew: &[u32],
) -> Option<u32> {
    node_int_width_with(node, slot, &slot_width_lookup(slot, slotw, ew))
}

/// B2 task 4: the width lookup behind the oracle's closures — an Int slot
/// reads the joined slot width; a List slot reads its fixed ELEMENT width
/// (an unset entry can only be a never-populated Empty list, whose reads
/// fault 85 before any width face — the conservative u64 default is safe).
pub(crate) fn slot_width_lookup<'a>(
    slot: &'a [SlotTy],
    slotw: &'a [Option<u32>],
    ew: &'a [u32],
) -> impl Fn(usize) -> Option<u32> + 'a {
    move |i| match slot.get(i) {
        Some(SlotTy::List) => match ew.get(i).copied() {
            Some(w) if w > 0 => Some(w),
            _ => Some(64),
        },
        _ => slotw.get(i).copied().flatten(),
    }
}

/// Whole-body slot-width join: every static write's expression width,
/// joined by max per slot, iterated to a fixpoint so a read that
/// textually precedes a wider write (a loop-carried rebind inside the
/// same body) settles on the final width. Result entry per slot:
/// `Some(w)` = every value the slot can hold fits `w` bits;
/// `None` = a bool-ish value can flow in (no uint width — consumers
/// keep the legacy uniform-u64 behavior there).
/// Static scan: does this body contain a u128 division or modulo (DIV/MOD
/// at width 128, or a compound `/=` on a u128 slot)? The shared soft-division
/// routine's frame scratch area is reserved at construction time (the probe
/// pass and the real lowering must see the identical frame layout), so the
/// answer must be computable before any `Lower` exists.
pub(crate) fn body_needs_divmod(
    nodes: &[Box<dyn IRNode>],
    slot: &[SlotTy],
    slotw: &[Option<u32>],
    ew: &[u32],
) -> bool {
    fn walk(n: &dyn IRNode, slot: &[SlotTy], slotw: &[Option<u32>], ew: &[u32]) -> bool {
        if let Some(w) = n.as_any().downcast_ref::<IRNodeWrapOne>() {
            return walk(&*w.node, slot, slotw, ew);
        }
        if let Ok(op) = Bytecode::try_from_u8(n.bytecode()) {
            match op {
                Bytecode::DIV | Bytecode::MOD => {
                    if node_int_width(n, slot, slotw, ew) == Some(128) {
                        return true;
                    }
                }
                // T2: a 128-bit-wide add_mod/mul_mod needs the same frame
                // workspace — add_mod lowers two shared-divmod calls and
                // mul_mod passes operands/results through the area to its
                // own routine (the divmod routine itself is emitted only
                // when a divmod call site asks for it).
                Bytecode::ADDMOD | Bytecode::MULMOD => {
                    if node_int_width(n, slot, slotw, ew) == Some(128) {
                        return true;
                    }
                }
                // T6: DIVUP/DIVEXACT at u128 ride the same shared routine
                Bytecode::DIVUP | Bytecode::DIVEXACT => {
                    if node_int_width(n, slot, slotw, ew) == Some(128) {
                        return true;
                    }
                }
                Bytecode::XOP => {
                    if let Some(p) = n.as_any().downcast_ref::<IRNodeParam1Single>() {
                        let (lxop, idx) = decode_local_operand_mark(p.para);
                        if lxop == LxOp::Div
                            && let Some(Some(128)) = slotw.get(idx as usize)
                            && matches!(slot.get(idx as usize), Some(SlotTy::Int))
                        {
                            return true;
                        }
                    }
                }
                // T8: the high-slot local compound fragment — a `/=` on a
                // u128 slot needs the soft-divmod save area like XOP's
                Bytecode::IRLIST
                    if n.as_any()
                        .downcast_ref::<IRNodeArray>()
                        .map(|a| local_compound_assign_parts(a).is_some())
                        .unwrap_or(false) =>
                {
                    let (_, idx, aop) = local_compound_assign_parts(n).unwrap();
                    if aop == Bytecode::DIV
                        && let Some(Some(128)) = slotw.get(idx as usize)
                        && matches!(slot.get(idx as usize), Some(SlotTy::Int))
                    {
                        return true;
                    }
                }
                // T19: the compound item assignment `l[i] /= v` on a u128
                // element slot runs the shared soft-divmod routine too —
                // the raw fragment's DIV is not a walked child (children()
                // does not descend into IRNodeBytecodes), so the DIV arm
                // above cannot see it. The receiver GET names the slot;
                // its fixed element width decides.
                Bytecode::IRLIST | Bytecode::IRBLOCK | Bytecode::IRBLOCKR => {
                    if let Some((_value, recv, _index, aop)) = compound_assign_parts(n)
                        && aop == Bytecode::DIV
                        && let Some(i) = slot_get_index(recv)
                        && ew.get(i as usize).copied() == Some(128)
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        children(n).into_iter().any(|c| walk(c, slot, slotw, ew))
    }
    nodes.iter().any(|n| walk(&**n, slot, slotw, ew))
}

/// P1 (§3 shared prework, u256 wide-arithmetic library): does this body use
/// the u256 library? The library's frame workspace (`u256_save_off`, see
/// [`Lower::new_mode_arena_bank`]) is reserved at construction time — the
/// probe pass and the real lowering must see the identical frame layout —
/// so the answer must be computable before any `Lower` exists.
///
/// T3/T4 lowered onto the library: MULADD/MULSUB at EVERY width (the
/// interpreter's 256-bit x·y±z intermediate), and MULDIV/MULDIVUP at the
/// u64 / u128 common widths (256-bit product ÷ the shared 256/128 routine;
/// the <= 32 widths stay on the inline single-limb path). The T26 FIN* task
/// (and any other `instruction.rs` u256-intermediate lowering) extends this
/// scan the same way — the u256 emit helpers reject at emission time
/// (`u256_save_off < 0`) when the reservation is missing.
pub(crate) fn body_needs_u256(
    nodes: &[Box<dyn IRNode>],
    slot: &[SlotTy],
    slotw: &[Option<u32>],
    ew: &[u32],
) -> bool {
    fn walk(n: &dyn IRNode, slot: &[SlotTy], slotw: &[Option<u32>], ew: &[u32]) -> bool {
        if let Some(w) = n.as_any().downcast_ref::<IRNodeWrapOne>() {
            return walk(&*w.node, slot, slotw, ew);
        }
        if let Ok(op) = Bytecode::try_from_u8(n.bytecode()) {
            match op {
                // T3 mul_add / mul_sub: the 256-bit intermediate is lowered
                // through the u256 library at every width.
                Bytecode::MULADD | Bytecode::MULSUB => return true,
                // T4 mul_div / mul_div_up at the u64 and u128 common widths
                // ride the 256/128 soft-division routine.
                Bytecode::MULDIV | Bytecode::MULDIVUP => {
                    if matches!(node_int_width(n, slot, slotw, ew), Some(64) | Some(128)) {
                        return true;
                    }
                }
                _ => {}
            }
            // T26: every FIN* node lowers through the u256 library (the
            // kernels stage their wide intermediates through the workspace;
            // even the pair-only kernels — quantize/sat_*/u64_mad/abs_diff_
            // lte — use the FIN park slots that live in the same
            // reservation). The scan is deliberately coarse: any FIN node
            // reserves the (frame-only) workspace, so probe and lowering
            // always agree on the frame layout.
            if matches!(
                op,
                Bytecode::FIN2
                    | Bytecode::FIN3
                    | Bytecode::FIN4
                    | Bytecode::FINP3
                    | Bytecode::FINP4
                    | Bytecode::FINPOW3
            ) {
                return true;
            }
        }
        let _ = (slot, slotw, ew); // extension point: match the lowering sites here
        children(n).into_iter().any(|c| walk(c, slot, slotw, ew))
    }
    nodes.iter().any(|n| walk(&**n, slot, slotw, ew))
}

/* ---- D2/D3 (fin-control survey): routine-amortization site counts ----
 *
 * The shared mul_wide / HalfUp / HalfEven routines pay for themselves only
 * from the 3rd same-primitive site in a body (inline 26·N vs routine
 * 43+11·N for mul_wide, 27·N vs 44+11·N for HalfUp, 30·N vs 48+11·N for
 * HalfEven — all break even at N = 3). The gate is a construction-time
 * decision like body_needs_u256: a pure function of the IR (the probe
 * pass and every relaxation pass see identical values, and the frame
 * layout never depends on it — the workspace reservation above is
 * unchanged, the inline mul_wide parks p0 in the same N0 slot). */

/// The per-primitive amortization threshold (see the block comment above).
pub(crate) const FIN_ROUTINE_MIN_SITES: usize = 3;

/// The body's STATIC site counts of the three routine-izable u256 library
/// primitives: (mul_wide, round_half_up, round_half_even). Mirrors the
/// emit sites — MULADD/MULSUB and the u64/u128 MULDIV/MULDIVUP in
/// emit/arith.rs, the per-kernel FIN table in emit/fin.rs and the isqrt
/// in lib_fin.rs — and must be kept in sync with them. Counts the
/// `emit_u128_round_quot` call sites ONLY (the u129 tail and wavg2's
/// specialized round never route through the shared HalfUp/HalfEven
/// routines).
pub(crate) fn body_routine_site_counts(
    nodes: &[Box<dyn IRNode>],
    slot: &[SlotTy],
    slotw: &[Option<u32>],
    ew: &[u32],
) -> (usize, usize, usize) {
    fn add_round(acc: &mut (usize, usize, usize), pol: FinRoundPolicy, n: usize) {
        match pol {
            FinRoundPolicy::HalfUp => acc.1 += n,
            FinRoundPolicy::HalfEven => acc.2 += n,
            _ => {}
        }
    }
    fn walk(
        n: &dyn IRNode,
        slot: &[SlotTy],
        slotw: &[Option<u32>],
        ew: &[u32],
        acc: &mut (usize, usize, usize),
    ) {
        if let Some(w) = n.as_any().downcast_ref::<IRNodeWrapOne>() {
            return walk(&*w.node, slot, slotw, ew, acc);
        }
        if let Ok(op) = Bytecode::try_from_u8(n.bytecode()) {
            match op {
                // T3: mul_add / mul_sub lower one mul_wide at EVERY width
                // (emit_muladdsub)
                Bytecode::MULADD | Bytecode::MULSUB => acc.0 += 1,
                // T4: mul_div / mul_div_up ride the u256 library (one
                // mul_wide each) at the u64/u128 common widths only
                Bytecode::MULDIV | Bytecode::MULDIVUP => {
                    if matches!(node_int_width(n, slot, slotw, ew), Some(64) | Some(128)) {
                        acc.0 += 1;
                    }
                }
                _ => {}
            }
            // T26 FIN*: the per-kernel static site table
            if matches!(
                op,
                Bytecode::FIN2
                    | Bytecode::FIN3
                    | Bytecode::FIN4
                    | Bytecode::FINP3
                    | Bytecode::FINP4
                    | Bytecode::FINPOW3
            ) {
                let para = if let Some(d) = n.as_any().downcast_ref::<IRNodeParam1Double>() {
                    Some(d.para)
                } else if let Some(t) = n.as_any().downcast_ref::<IRNodeParam1Triple>() {
                    Some(t.para)
                } else {
                    n.as_any()
                        .downcast_ref::<IRNodeParam1Quad>()
                        .map(|q| q.para)
                };
                if let Some(para) = para
                    && let Ok(spec) = fin_spec_lookup(op, para)
                {
                    let pol = spec.round_or_exact();
                    let half = matches!(pol, FinRoundPolicy::HalfUp | FinRoundPolicy::HalfEven);
                    match spec.kernel {
                        // emit_fin2: x·y plus the isqrt's cand·cand
                        // (lib_fin.rs); the Ceil arm adds f·f
                        FinKernel::SqrtMul => {
                            acc.0 += 2 + usize::from(pol == FinRoundPolicy::Ceil);
                        }
                        FinKernel::Div => {
                            if half {
                                add_round(acc, pol, 1);
                            }
                        }
                        // one mul_wide each; MulShr / MulDivDenAdd /
                        // U64Mad never reach emit_u128_round_quot
                        FinKernel::MulDiv
                        | FinKernel::ScaledDiv
                        | FinKernel::DevScaled
                        | FinKernel::ScaledAdd
                        | FinKernel::ScaledSub
                        | FinKernel::MulDivDenSub => {
                            acc.0 += 1;
                            if half {
                                add_round(acc, pol, 1);
                            }
                        }
                        FinKernel::MulShr | FinKernel::MulDivDenAdd | FinKernel::U64Mad => {
                            acc.0 += 1;
                        }
                        // emit_fin4: one mul_wide (+ the round tail)
                        FinKernel::MulAddDiv | FinKernel::MulSubDiv => {
                            acc.0 += 1;
                            if half {
                                add_round(acc, pol, 1);
                            }
                        }
                        // three chained mul_wides, one round tail
                        FinKernel::Mul3Div => {
                            acc.0 += 3;
                            if half {
                                add_round(acc, pol, 1);
                            }
                        }
                        // wavg2's round is specialized (emit_wavg2_round)
                        FinKernel::Wavg2 => {
                            acc.0 += 1;
                        }
                        // start·left + end·weight, one round tail
                        FinKernel::Lerp => {
                            acc.0 += 2;
                            if half {
                                add_round(acc, pol, 1);
                            }
                        }
                        // emit_finpow3: two mul_wide + two HalfUp round
                        // sites inside the square-and-multiply loop
                        FinKernel::RPow => {
                            acc.0 += 2;
                            acc.1 += 2;
                        }
                        // emit_finp4: two cross products each
                        FinKernel::WithinBps
                        | FinKernel::CrossLte
                        | FinKernel::CrossGte
                        | FinKernel::CrossEq => {
                            acc.0 += 2;
                        }
                        // Quantize / SatAdd / SatSub / AbsDiffLte: no
                        // mul_wide, no u128 round tail
                        _ => {}
                    }
                }
            }
        }
        for c in children(n) {
            walk(c, slot, slotw, ew, acc);
        }
    }
    let mut acc = (0usize, 0usize, 0usize);
    for n in nodes {
        walk(&**n, slot, slotw, ew, &mut acc);
    }
    acc
}

/// A9 (survey arith.md): the per-primitive amortization threshold for the
/// shared u128 multiply routine. The routine body is 34 slots (4 saves +
/// 4 operand loads + the 19-slot checked-mul core + 2 result stores +
/// 4 restores + `jr a0`) and a site stages 7 slots (4 sd + `jal a0` +
/// 2 result ld) against the 19-slot inline form — 34 + 7N < 19N breaks
/// even exactly at N = 3, the same point the D2/D3 FIN routines amortize
/// at (a 2-site body would REGRESS by 3 slots, so the gate is 3, not the
/// survey sketch's optimistic 2).
pub(crate) const MUL128_ROUTINE_MIN_SITES: usize = 3;

/// A9: the body's STATIC site count of the u128 multiply primitive (the
/// emit_u128_mul / emit_u128_mul_keep call sites; mirrors the emit sites
/// and must be kept in sync with them):
/// · MUL at the u128 width (emit_bin128's MUL arm) — 1 site;
/// · POW at the u128 width (emit_u128_pow keeps two mul_keep calls in its
///   square-and-multiply loop) — 2 sites;
/// · XOP `*=` on a u128 int slot (emit_xop128_k's k >= 2 arm and the
///   variable-rhs arm of emit_xop_stmt) — 1 site; a constant rhs 0/1
///   folds without a mul;
/// · the T8 high-slot fragment `*=` on a u128 slot (the same emit_xop_stmt
///   path) — 1 site, same 0/1 fold;
/// · T19 `l[i] *= v` on a u128 element (list.rs) — 1 site;
/// · FIN Quantize (fin.rs: quo·step, checked) — 1 site, Floor and Ceil
///   alike (each branch lowers exactly one emit_u128_mul).
/// A pure IR function (the D2/D3 construction-time gate rule): the probe
/// pass and every relaxation pass see identical values, and the frame
/// layout never depends on the count directly (the divmod workspace it
/// shares is reserved beside `body_needs_divmod` from the same count).
pub(crate) fn body_u128_mul_site_count(
    nodes: &[Box<dyn IRNode>],
    slot: &[SlotTy],
    slotw: &[Option<u32>],
    ew: &[u32],
) -> usize {
    fn walk(n: &dyn IRNode, slot: &[SlotTy], slotw: &[Option<u32>], ew: &[u32], acc: &mut usize) {
        if let Some(w) = n.as_any().downcast_ref::<IRNodeWrapOne>() {
            return walk(&*w.node, slot, slotw, ew, acc);
        }
        if let Ok(op) = Bytecode::try_from_u8(n.bytecode()) {
            match op {
                // the eval.rs u128 route fires for the common width 128
                // (a mixed widthless/u128 operand routes too but compiles
                // -rejects at the arm's width check before any site — not
                // counted, nothing is emitted for a rejected body)
                Bytecode::MUL | Bytecode::POW => {
                    if node_int_width(n, slot, slotw, ew) == Some(128) {
                        *acc += if op == Bytecode::POW { 2 } else { 1 };
                    }
                }
                Bytecode::XOP => {
                    if let Some(p) = n.as_any().downcast_ref::<IRNodeParam1Single>() {
                        let (lxop, idx) = decode_local_operand_mark(p.para);
                        if lxop == LxOp::Mul
                            && let Some(Some(128)) = slotw.get(idx as usize)
                            && matches!(slot.get(idx as usize), Some(SlotTy::Int))
                            && !matches!(int_literal(&*p.subx), Some(0) | Some(1))
                        {
                            *acc += 1;
                        }
                    }
                }
                // T8: the high-slot local compound fragment (slots >= 64)
                Bytecode::IRLIST
                    if n.as_any()
                        .downcast_ref::<IRNodeArray>()
                        .map(|a| local_compound_assign_parts(a).is_some())
                        .unwrap_or(false) =>
                {
                    let (value, idx, aop) = local_compound_assign_parts(n).unwrap();
                    if aop == Bytecode::MUL
                        && let Some(Some(128)) = slotw.get(idx as usize)
                        && matches!(slot.get(idx as usize), Some(SlotTy::Int))
                        && !matches!(int_literal(value), Some(0) | Some(1))
                    {
                        *acc += 1;
                    }
                }
                // T19: the compound item assignment `l[i] *= v` on a u128
                // element slot (children() does not descend into
                // IRNodeBytecodes, so the fragment's MUL is only visible
                // here — same shape as body_needs_divmod's T19 arm)
                Bytecode::IRLIST | Bytecode::IRBLOCK | Bytecode::IRBLOCKR => {
                    if let Some((_value, recv, _index, aop)) = compound_assign_parts(n)
                        && aop == Bytecode::MUL
                        && let Some(i) = slot_get_index(recv)
                        && ew.get(i as usize).copied() == Some(128)
                    {
                        *acc += 1;
                    }
                }
                _ => {}
            }
            // T26 FIN*: Quantize lowers one checked u128 mul per site
            if matches!(
                op,
                Bytecode::FIN2
                    | Bytecode::FIN3
                    | Bytecode::FIN4
                    | Bytecode::FINP3
                    | Bytecode::FINP4
                    | Bytecode::FINPOW3
            ) {
                let para = if let Some(d) = n.as_any().downcast_ref::<IRNodeParam1Double>() {
                    Some(d.para)
                } else if let Some(t) = n.as_any().downcast_ref::<IRNodeParam1Triple>() {
                    Some(t.para)
                } else {
                    n.as_any()
                        .downcast_ref::<IRNodeParam1Quad>()
                        .map(|q| q.para)
                };
                if let Some(para) = para
                    && let Ok(spec) = fin_spec_lookup(op, para)
                    && spec.kernel == FinKernel::Quantize
                {
                    *acc += 1;
                }
            }
        }
        for c in children(n) {
            walk(c, slot, slotw, ew, acc);
        }
    }
    let mut acc = 0usize;
    for n in nodes {
        walk(&**n, slot, slotw, ew, &mut acc);
    }
    acc
}

/// T26: the body's static FIN nesting depth (0 = no FIN node). An outer
/// FIN node parks its already-evaluated operands while the remaining
/// operand expressions evaluate, including nested FIN calls, so the frame
/// reserves one 4-slot park area per level on the deepest FIN chain.
pub(crate) fn fin_nesting_depth(nodes: &[Box<dyn IRNode>]) -> usize {
    fn walk(n: &dyn IRNode) -> usize {
        if let Some(w) = n.as_any().downcast_ref::<IRNodeWrapOne>() {
            return walk(&*w.node);
        }
        let child = children(n).into_iter().map(walk).max().unwrap_or(0);
        let is_fin = Bytecode::try_from_u8(n.bytecode())
            .map(|op| {
                matches!(
                    op,
                    Bytecode::FIN2
                        | Bytecode::FIN3
                        | Bytecode::FIN4
                        | Bytecode::FINP3
                        | Bytecode::FINP4
                        | Bytecode::FINPOW3
                )
            })
            .unwrap_or(false);
        if is_fin { child + 1 } else { child }
    }
    nodes.iter().map(|n| walk(&**n)).max().unwrap_or(0)
}

/// The three faces of the Task-1 width join that the plan walk consumes.
pub(crate) struct SlotWidths {
    /// the joined static width per slot (`Some(0)` is the mixed-u128
    /// sentinel, `None` the bool-ish/no-static-width face)
    pub slot_w: Vec<Option<u32>>,
    /// narrow-PUT face: the `as bytes` view of a slot with not-all-equal
    /// write widths → the runtime width shadow (`FramePlan::dyn_w`)
    pub put_view_mixed: Vec<bool>,
    /// D1①: slots whose write sites land ≥2 distinct sub-128 static widths
    /// AND that are read outside an `as bytes` view — `Some((min, max))`.
    /// The interpreter reads such a slot at its runtime tag width, the
    /// kernel at the joined width, so one body would compute two different
    /// result widths; the plan walk compile-rejects the shape (the same
    /// stance as the mixed-u128 sentinel above).
    pub mixed_read: Vec<Option<(u32, u32)>>,
}

pub(crate) fn join_slot_widths(
    nodes: &[Box<dyn IRNode>],
    slot: &[SlotTy],
    ew: &[u32],
) -> SlotWidths {
    // internal lattice: 0 = no write seen, 1 = pure bool (canonical byte),
    // 8/16/32/64 = width, 128 = u128 (task 3), 254 = mixed u128/sub-128
    // flows (compile-rejected), 255 = mixed bool-ish (no static width)
    const BOOLISH: u8 = 255;
    const MIXED128: u8 = 254;
    const U128: u8 = 128;
    fn join(a: u8, b: u8) -> u8 {
        match (a, b) {
            (0, x) | (x, 0) => x,
            // task 3: a slot fed both u128 and ANY other width (including
            // bool-ish flows) cannot give every flow its interpreter face —
            // a u64 store into a 128-joined slot would widen its arithmetic,
            // and a bool flow into a 16-byte cell would truncate a u128
            // value's high half. Mark mixed; the plan walk rejects before
            // any lowering.
            (U128, y) | (y, U128) if y != 0 && y != U128 => MIXED128,
            (x, y) if x == BOOLISH || y == BOOLISH => BOOLISH,
            (x, y) if x == MIXED128 || y == MIXED128 => MIXED128,
            (x, y) if x == 1 || y == 1 => {
                if x == 1 && y == 1 {
                    1
                } else {
                    BOOLISH // bool mixed with a real width
                }
            }
            (x, y) => x.max(y),
        }
    }
    /// D1①: the write sites' landed static widths per Int slot, as a bitmask
    /// over {8, 16, 32, 64} (real widths only — bool/nil/u128/mixed codes
    /// carry no sub-128 narrow face). Set only with a converged width table
    /// (one walk = one stable pass), so an XOP rhs that reads a still-moving
    /// slot cannot contribute an intermediate width.
    fn land_bit(w: u8) -> u8 {
        match w {
            8 => 1,
            16 => 2,
            32 => 4,
            64 => 8,
            _ => 0,
        }
    }
    fn land_widths(mask: u8) -> (u32, u32) {
        let mut lo = 0u32;
        let mut hi = 0u32;
        for (bit, w) in [(1u8, 8u32), (2, 16), (4, 32), (8, 64)] {
            if mask & bit != 0 {
                if lo == 0 {
                    lo = w;
                }
                hi = w;
            }
        }
        (lo, hi)
    }
    fn bump(v: &mut [u32], idx: usize) {
        if idx < v.len() {
            v[idx] += 1;
        }
    }
    /// per-pass read faces: every Int-slot read (`reads`) and the subset of
    /// those that sit inside an `as bytes` view of EXACTLY that slot
    /// (`views`). A read is "non-view" iff `reads > views` — the view is a
    /// pass-through (the shadow replays its width), an arithmetic/base-width
    /// read is not.
    #[derive(Default)]
    struct ReadFaces {
        reads: Vec<u32>,
        views: Vec<u32>,
    }
    fn walk(
        node: &dyn IRNode,
        slot: &[SlotTy],
        w: &mut Vec<u8>,
        ew: &[u32],
        dw: &mut DynW,
        land: &mut Vec<u8>,
        rf: &mut ReadFaces,
    ) {
        if let Some(wr) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
            return walk(&*wr.node, slot, w, ew, dw, land, rf);
        }
        let grow = |w: &mut Vec<u8>, idx: usize| {
            while w.len() <= idx {
                w.push(0);
            }
        };
        if let Ok(op) = Bytecode::try_from_u8(node.bytecode()) {
            match op {
                Bytecode::PUT => {
                    if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1Single>() {
                        let idx = p.para as usize;
                        if matches!(slot.get(idx), Some(SlotTy::Int)) {
                            let e = expr_w(&*p.subx, slot, w, ew);
                            grow(w, idx);
                            dw.record(idx, e);
                            land[idx] |= land_bit(e);
                            w[idx] = join(w[idx], e);
                        }
                    }
                }
                Bytecode::XOP => {
                    if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1Single>() {
                        let (_, idx) = decode_local_operand_mark(p.para);
                        let idx = idx as usize;
                        if matches!(slot.get(idx), Some(SlotTy::Int)) {
                            let e = expr_w(&*p.subx, slot, w, ew);
                            grow(w, idx);
                            dw.record(idx, e);
                            // D1b: XOP is a read-modify-write, but its
                            // IMPLICIT self-read is a shadow-protected face,
                            // not an independent observation channel: the
                            // interpreter reads the slot at the runtime tag
                            // width and the `dyn_w` shadow replays exactly
                            // the `max(current, rhs)` growth (`shadow_grow`),
                            // so a viewed slot updated by `+=` must not count
                            // this read (`rf.reads > rf.views` would make it
                            // a D1① candidate — the corpus
                            // `narrow_put_compound_growth_matches_xop_join`
                            // shapes are green before and after D1). The
                            // EXPLICIT rhs reads stay in the child walk.
                            // T5/T7: XOP computes at the slot/rhs COMMON
                            // width and stores the WIDENED result — a
                            // narrower rhs never narrows or mixes the slot
                            // (unlike PUT, which stores the narrow value
                            // itself). Widthless/bool rhs flows keep PUT's
                            // conservative join (a bool rhs on a u128 slot
                            // still lands in the mixed-width reject).
                            if e == BOOLISH || e <= 1 || w[idx] <= 1 || w[idx] == BOOLISH {
                                w[idx] = join(w[idx], e);
                            } else if e > w[idx] {
                                w[idx] = e;
                            }
                            // the unit lands at the UPDATED slot width
                            land[idx] |= land_bit(w[idx]);
                        }
                    }
                }
                // T11: constant-index local_x_put(i, v) — the PUT width face
                Bytecode::PUTX => {
                    if let Some(p) = node.as_any().downcast_ref::<IRNodeDouble>()
                        && let Ok(idx) = local_x_slot_index(&*p.subx, "PUTX")
                    {
                        let idx = idx as usize;
                        if matches!(slot.get(idx), Some(SlotTy::Int)) {
                            let e = expr_w(&*p.suby, slot, w, ew);
                            grow(w, idx);
                            dw.record(idx, e);
                            land[idx] |= land_bit(e);
                            w[idx] = join(w[idx], e);
                        }
                    }
                }
                // T8: the high-slot local compound fragment joins the slot
                // width exactly like XOP
                Bytecode::IRLIST
                    if node
                        .as_any()
                        .downcast_ref::<IRNodeArray>()
                        .map(|a| local_compound_assign_parts(a).is_some())
                        .unwrap_or(false) =>
                {
                    let (value, idx, _) = local_compound_assign_parts(node).unwrap();
                    let idx = idx as usize;
                    if matches!(slot.get(idx), Some(SlotTy::Int)) {
                        let e = expr_w(value, slot, w, ew);
                        grow(w, idx);
                        dw.record(idx, e);
                        land[idx] |= land_bit(e);
                        // D1b: the compound fragment's implicit self-read is
                        // the same shadow-protected face as XOP's above — the
                        // slot's own read is not an independent observation
                        // channel (only the explicit rhs reads count).
                        w[idx] = join(w[idx], e);
                    }
                }
                // narrow-PUT face: an `as bytes` VIEW of a slot — the one
                // channel where the interpreter's per-assignment width is
                // directly observable (cast_bytes emits the value's own
                // width; see the DynW doc)
                Bytecode::CBYTES => {
                    if let Some(p) = node.as_any().downcast_ref::<IRNodeSingle>() {
                        let mut inner: &dyn IRNode = &*p.subx;
                        while let Some(wr) = inner.as_any().downcast_ref::<IRNodeWrapOne>() {
                            inner = &*wr.node;
                        }
                        if let Some(idx) = slot_get_index(inner)
                            && matches!(slot.get(idx as usize), Some(SlotTy::Int))
                        {
                            dw.viewed(idx as usize);
                            // D1①: a view of EXACTLY this slot. The
                            // inner read still counts in `reads` (the
                            // child walk revisits it), so a slot whose
                            // every read is a view has reads == views.
                            bump(&mut rf.views, idx as usize);
                        }
                    }
                }
                // D1①: the local read faces — GET/GET0..GET3 (slot
                // number in `para`/the opcode) and GETX (constant index).
                // Counted here so the plan walk can tell a slot that is
                // only ever VIEWED (`as bytes`) from one whose joined width
                // feeds arithmetic (the interpreter would compute there at
                // the runtime tag width instead).
                Bytecode::GET
                | Bytecode::GET0
                | Bytecode::GET1
                | Bytecode::GET2
                | Bytecode::GET3 => {
                    let idx = match op {
                        Bytecode::GET => node
                            .as_any()
                            .downcast_ref::<IRNodeParam1>()
                            .map(|p| p.para as usize),
                        Bytecode::GET0 => Some(0),
                        Bytecode::GET1 => Some(1),
                        Bytecode::GET2 => Some(2),
                        _ => Some(3),
                    };
                    if let Some(idx) = idx
                        && matches!(slot.get(idx), Some(SlotTy::Int))
                    {
                        bump(&mut rf.reads, idx);
                    }
                }
                Bytecode::GETX => {
                    if let Some(p) = node.as_any().downcast_ref::<IRNodeSingle>()
                        && let Ok(idx) = local_x_slot_index(&*p.subx, "GETX")
                        && matches!(slot.get(idx as usize), Some(SlotTy::Int))
                    {
                        bump(&mut rf.reads, idx as usize);
                    }
                }
                _ => {}
            }
        }
        for c in children(node) {
            walk(c, slot, w, ew, dw, land, rf);
        }
    }
    fn expr_w(node: &dyn IRNode, slot: &[SlotTy], w: &[u8], ew: &[u32]) -> u8 {
        if let Some(wr) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
            return expr_w(&*wr.node, slot, w, ew);
        }
        // A `nil` literal contributes NO width to its slot: a slot whose
        // only write is `nil` stays at the "no write seen" code (which
        // resolves to the legacy u64 width), and a nil mixed with a real
        // width keeps that width. (Nil itself never reaches an arithmetic
        // face — its consumers guard 71.)
        if let Ok(Bytecode::PNIL) = Bytecode::try_from_u8(node.bytecode()) {
            return 0;
        }
        let get = |i: usize| -> Option<u32> {
            // B2 task 4: a List slot's width IS its fixed element width
            if matches!(slot.get(i), Some(SlotTy::List)) {
                return match ew.get(i).copied() {
                    Some(x) if x > 0 => Some(x),
                    _ => Some(64),
                };
            }
            match w.get(i) {
                Some(0) | None => None, // unseen this round: contributes nothing
                Some(255) => None,
                Some(x) => Some(*x as u32),
            }
        };
        // node_int_width with the internal-code lookup; the XOP/GET arms
        // call the closure, everything else is structural
        match node_int_width_with(node, slot, &get) {
            Some(v) => v as u8,
            None => BOOLISH,
        }
    }
    let mut w = vec![0u8; slot.len()];
    let mut dw = DynW::new(slot.len());
    // D1①: the landed-width / read-face tables are rebuilt every pass. The
    // loop exits on the pass that changes nothing, so the tables kept here
    // are the ones computed against the CONVERGED width table — no
    // intermediate lattice value can leak into a reject decision. (`dw`
    // stays cumulative: its flags are monotone by construction.)
    let mut land = vec![0u8; slot.len()];
    let mut rf = ReadFaces {
        reads: vec![0; slot.len()],
        views: vec![0; slot.len()],
    };
    for _ in 0..64 {
        let before = w.clone();
        let dw_before = dw.snapshot();
        for v in land.iter_mut() {
            *v = 0;
        }
        for v in rf.reads.iter_mut().chain(rf.views.iter_mut()) {
            *v = 0;
        }
        for n in nodes {
            walk(&**n, slot, &mut w, ew, &mut dw, &mut land, &mut rf);
        }
        if w == before && dw.snapshot() == dw_before {
            break;
        }
    }
    // D1① witness pass. The reject fires only when a mixed slot's width
    // escapes to a BYTE BOUNDARY: the interpreter answers such a read with
    // the value's runtime tag width, the kernel with the joined width, so
    // the emitted length (or a copied value's width) can differ. Two shapes
    // are benign and stay compilable:
    //  - the read only feeds a comparison, or arithmetic already dominated
    //    by a wider operand (the result width is the same either way) — the
    //    HIP5/hacd200 corpus kernels rely on this;
    //  - the slot is only ever read through `as bytes` (the dyn_w shadow
    //    replays its width).
    // D1b: a compound assignment's (XOP / IRLIST fragment) IMPLICIT self-read
    // is part of the `dyn_w` shadow face, not an escape channel — the
    // interpreter's read-modify-write grows the runtime width by
    // `max(current, rhs)` and `shadow_grow` replays exactly that, so `+=` on
    // a viewed mixed slot stays compilable (the corpus
    // `narrow_put_compound_growth_matches_xop_join` bodies). Its stored width
    // is therefore compared as `max(shadow floor, rhs)` — the target slot's
    // narrowest landed width floors the result, so a change already swallowed
    // by a wider shadow (HIP5's `sum += total`) emits no different length.
    // The EXPLICIT rhs read still propagates: when its join exceeds the floor,
    // a narrow runtime rhs makes the kernel over-grow (a mixed-rhs `v += x`
    // stays rejected).
    // Observability is seeded at every `as bytes` view and propagated through
    // stores: a value written into an observable slot carries its width to
    // the byte boundary, so a DIRECT slot read there (`var v = x`) makes x's
    // width observable (and, if x is the mixed slot, divergent).
    fn direct_read(node: &dyn IRNode) -> Option<usize> {
        let mut n = node;
        while let Some(wr) = n.as_any().downcast_ref::<IRNodeWrapOne>() {
            n = &*wr.node;
        }
        slot_get_index(n).map(|i| i as usize)
    }
    /// `(target slot, stored-width root, shadow floor)`: the node whose static
    /// width IS the width the store lands, plus the runtime shadow's lower
    /// bound at an XOP-class store. A plain PUT/PUTX stores the value's own
    /// width (floor `None`). A compound store lands `max(shadow, rhs)`: the
    /// interpreter's `max(current tag, rhs tag)`, the kernel's `max(previous
    /// shadow, rhs static width)` — the slot's own read is replayed by the
    /// shadow (`shadow_grow`), so its contribution floors the result instead
    /// of propagating (D1b: the implicit self-read is not an escape channel).
    fn collect_obs<'a>(
        node: &'a dyn IRNode,
        slot: &[SlotTy],
        land: &[u8],
        writes: &mut Vec<(usize, &'a dyn IRNode, Option<u32>)>,
        views: &mut Vec<(&'a dyn IRNode, Option<usize>)>,
    ) {
        if let Some(wr) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
            return collect_obs(&*wr.node, slot, land, writes, views);
        }
        if let Ok(op) = Bytecode::try_from_u8(node.bytecode()) {
            match op {
                Bytecode::PUT => {
                    if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1Single>()
                        && matches!(slot.get(p.para as usize), Some(SlotTy::Int))
                    {
                        writes.push((p.para as usize, &*p.subx, None));
                    }
                }
                Bytecode::PUTX => {
                    if let Some(p) = node.as_any().downcast_ref::<IRNodeDouble>()
                        && let Ok(idx) = local_x_slot_index(&*p.subx, "PUTX")
                        && matches!(slot.get(idx as usize), Some(SlotTy::Int))
                    {
                        writes.push((idx as usize, &*p.suby, None));
                    }
                }
                Bytecode::XOP => {
                    if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1Single>() {
                        let (_, idx) = decode_local_operand_mark(p.para);
                        if matches!(slot.get(idx as usize), Some(SlotTy::Int)) {
                            // D1b: the stored width is `max(shadow, rhs)`.
                            // The shadow half is replayed exactly on both
                            // channels, so it is a FLOOR (the target slot's
                            // narrowest landed width), never a propagation
                            // edge. The rhs read still propagates: when its
                            // join exceeds the floor, a narrow runtime rhs
                            // makes the kernel over-grow (`v += x` with a
                            // mixed `x` stays rejected).
                            let floor = land_widths(land.get(idx as usize).copied().unwrap_or(0)).0;
                            writes.push((idx as usize, &*p.subx, Some(floor)));
                        }
                    }
                }
                Bytecode::IRLIST if local_compound_assign_parts(node).is_some() => {
                    let (value, idx, _) = local_compound_assign_parts(node).unwrap();
                    if matches!(slot.get(idx as usize), Some(SlotTy::Int)) {
                        // same XOP-class face as the arm above
                        let floor = land_widths(land.get(idx as usize).copied().unwrap_or(0)).0;
                        writes.push((idx as usize, value, Some(floor)));
                    }
                }
                Bytecode::CBYTES => {
                    if let Some(p) = node.as_any().downcast_ref::<IRNodeSingle>() {
                        let mut inner: &dyn IRNode = &*p.subx;
                        while let Some(wr) = inner.as_any().downcast_ref::<IRNodeWrapOne>() {
                            inner = &*wr.node;
                        }
                        let idx = slot_get_index(inner)
                            .map(|i| i as usize)
                            .filter(|i| matches!(slot.get(*i), Some(SlotTy::Int)));
                        views.push((&*p.subx, idx));
                    }
                }
                _ => {}
            }
        }
        for c in children(node) {
            collect_obs(c, slot, land, writes, views);
        }
    }
    // the cheap gate first: no slot lands ≥2 sub-128 widths with a non-view
    // read → nothing to analyze (the common body), so the observability
    // collection below is skipped entirely.
    let candidates: Vec<usize> = (0..slot.len())
        .filter(|&i| {
            matches!(slot.get(i), Some(SlotTy::Int))
                && land[i].count_ones() >= 2
                && rf.reads[i] > rf.views[i]
        })
        .collect();
    let mut writes: Vec<(usize, &dyn IRNode, Option<u32>)> = Vec::new();
    let mut views: Vec<(&dyn IRNode, Option<usize>)> = Vec::new();
    if !candidates.is_empty() {
        for n in nodes {
            collect_obs(&**n, slot, &land, &mut writes, &mut views);
        }
    }
    // `carried[i]`: i's width reaches a byte boundary through a store value.
    // `roots`: `(expression, shadow floor)` whose width IS an emitted length
    // at that boundary (`floor` = the compound store's replayed shadow lower
    // bound, maxed into the result).
    let mut carried = vec![false; slot.len()];
    let mut roots: Vec<(&dyn IRNode, Option<u32>)> = Vec::new();
    let mut obs: Vec<usize> = Vec::new();
    let mut queued = vec![false; slot.len()];
    for (term, idx) in &views {
        match idx {
            Some(i) => {
                if !queued[*i] {
                    queued[*i] = true;
                    obs.push(*i);
                }
            }
            None => roots.push((*term, None)),
        }
    }
    let mut k = 0;
    while k < obs.len() {
        let s = obs[k];
        k += 1;
        for (idx, root, floor) in &writes {
            if *idx != s {
                continue;
            }
            // D1b: a compound store's width is `max(shadow, rhs)` — the
            // shadow half is replayed on both channels, so it only clamps
            // (floors) the compared width; the rhs still propagates through
            // the root expression. A plain store has no floor and keeps the
            // copy channel below (`var v = x`).
            if floor.is_some() {
                roots.push((*root, *floor));
                continue;
            }
            match direct_read(*root) {
                // a copy: the interpreter stores the source's tag width, the
                // kernel the source slot's join
                Some(u) => {
                    if !carried[u] {
                        carried[u] = true;
                        if !queued[u] {
                            queued[u] = true;
                            obs.push(u);
                        }
                    }
                }
                None => roots.push((*root, None)),
            }
        }
    }
    let get_hi = |j: usize| -> Option<u32> {
        if matches!(slot.get(j), Some(SlotTy::List)) {
            return match ew.get(j).copied() {
                Some(x) if x > 0 => Some(x),
                _ => Some(64),
            };
        }
        match w.get(j) {
            Some(0) | None => None,
            Some(255) => None,
            Some(x) => Some(*x as u32),
        }
    };
    // apply a compound store's shadow floor: the emitted width is
    // `max(shadow, rhs)` and the shadow never narrows below the slot's
    // narrowest landed width, so a value the floor swallows changes no byte
    // (the same "wider operand absorbs the change" rule as arithmetic).
    let clamp = |w: Option<u32>, floor: Option<u32>| -> Option<u32> {
        match (w, floor) {
            (Some(w), Some(f)) => Some(w.max(f)),
            (w, _) => w,
        }
    };
    let mut mixed_read: Vec<Option<(u32, u32)>> = vec![None; slot.len()];
    for &i in &candidates {
        let (lo, hi) = land_widths(land[i]);
        let low = |j: usize| -> Option<u32> { if j == i { Some(lo) } else { get_hi(j) } };
        let escapes = carried[i]
            || roots.iter().any(|(r, floor)| {
                clamp(node_int_width_with(*r, slot, &get_hi), *floor)
                    != clamp(node_int_width_with(*r, slot, &low), *floor)
            });
        if escapes {
            mixed_read[i] = Some((lo, hi));
        }
    }
    let slotw = w
        .into_iter()
        .map(|c| match c {
            BOOLISH => None,
            0 => Some(64),
            // mixed u128/sub-128 flows: the sentinel width 0 — the plan walk
            // scans for it and rejects the body before any lowering runs
            MIXED128 => Some(0),
            x => Some(x as u32),
        })
        .collect();
    SlotWidths {
        slot_w: slotw,
        put_view_mixed: dw.finish(),
        mixed_read,
    }
}

/// Narrow-PUT dynamic-width face detection (the interpreter's per-assignment
/// width vs the kernel's one-static-width cell).
///
/// The interpreter stores an assignment's VALUE with its own width tag
/// (`locals.save` keeps the popped value untouched; `cast_bytes` emits the
/// CURRENT tag's width BE) — so a slot assigned `1001` then `0` reads back
/// through `as bytes` as ONE byte, and the same `as bytes` site can emit
/// different lengths for different inputs when the assignments sit in
/// branches. The kernel cell has one static width (the join), so its `as
/// bytes` view is fixed — the divergence the g17 no-suffix errno bodies hit
/// (interp `oe = [0]` vs kernel `oe = [0, 0]`).
///
/// The plan records, per int slot: (a) every `as bytes` VIEW of the slot,
/// and (b) the min/max static width any write site can store (plain PUT /
/// PUTX store their rhs's own width; XOP-class stores grow by the rhs). A
/// slot with both a view and NOT-all-equal write widths needs the runtime
/// width shadow (`FramePlan::dyn_w`) to reproduce the interpreter's view
/// exactly; single-width slots keep the byte-identical static lowering.
pub(crate) struct DynW {
    min_w: Vec<u8>,
    max_w: Vec<u8>,
    viewed: Vec<bool>,
}

impl DynW {
    fn new(n: usize) -> Self {
        DynW {
            min_w: vec![0; n],
            max_w: vec![0; n],
            viewed: vec![false; n],
        }
    }
    /// one write-site width contribution (lattice code; real widths only —
    /// bool/nil/u128/mixed codes carry no narrow-PUT face of their own)
    fn record(&mut self, idx: usize, e: u8) {
        if !matches!(e, 8 | 16 | 32 | 64) {
            return;
        }
        if self.min_w[idx] == 0 || e < self.min_w[idx] {
            self.min_w[idx] = e;
        }
        if e > self.max_w[idx] {
            self.max_w[idx] = e;
        }
    }
    fn viewed(&mut self, idx: usize) {
        self.viewed[idx] = true;
    }
    /// the write widths feed off the width lattice (an XOP rhs can read a
    /// slot whose width is still converging), so the flags iterate with it
    fn snapshot(&self) -> (Vec<u8>, Vec<u8>) {
        (self.min_w.clone(), self.max_w.clone())
    }
    fn finish(self) -> Vec<bool> {
        self.min_w
            .iter()
            .zip(&self.max_w)
            .zip(&self.viewed)
            .map(|((lo, hi), v)| *v && *lo != 0 && lo != hi)
            .collect()
    }
}

/// [`node_int_width`] with the slot-width lookup abstracted (the fixpoint
/// walker runs on internal lattice codes instead of `Option<u32>`).
pub(crate) fn node_int_width_with(
    node: &dyn IRNode,
    slot: &[SlotTy],
    slotw: &dyn Fn(usize) -> Option<u32>,
) -> Option<u32> {
    // The generic core mirrors node_int_width's GET/XOP lookups; rather
    // than duplicating the whole match, reuse it through a tiny adapter:
    // both entry points differ ONLY in how they read a slot's width.
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return node_int_width_with(&*w.node, slot, slotw);
    }
    // C3-R1: struct wrapper transparency — a field read's width is its
    // ITEMGET subtree's width (the receiver list slot's fixed element
    // width, i.e. the struct's field width); a creation/retyping sideband
    // views as its inner node. Without this the wrapper's ITEMGET op
    // downcasts to nothing and every wrapped operand reads as widthless.
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return node_int_width_with(&*n.node, slot, slotw);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return node_int_width_with(&*f.read, slot, slotw);
    }
    let Ok(op) = Bytecode::try_from_u8(node.bytecode()) else {
        return None;
    };
    use Bytecode::*;
    match op {
        GET | GET0 | GET1 | GET2 | GET3 => {
            let idx = match op {
                GET => node.as_any().downcast_ref::<IRNodeParam1>()?.para as usize,
                GET0 => 0,
                GET1 => 1,
                GET2 => 2,
                _ => 3,
            };
            match slot.get(idx) {
                // the lookup's None covers the bool-ish join (dynamically
                // widthed — consumers treat it as the legacy u64 for
                // arithmetic and reject it for `as bytes`); every caller
                // passes the joined table from [`join_slot_widths`]
                Some(SlotTy::Int) => slotw(idx),
                // T16: a map slot's fixed value width (None for the Bytes
                // species / an always-empty Unset map)
                Some(SlotTy::Map(MapValKind::Uint(w))) => Some(*w),
                _ => None,
            }
        }
        XOP => {
            let n = node.as_any().downcast_ref::<IRNodeParam1Single>()?;
            let (_, idx) = decode_local_operand_mark(n.para);
            let old = match slot.get(idx as usize) {
                Some(SlotTy::Int) => slotw(idx as usize),
                _ => None,
            };
            widen2(old, node_int_width_with(&*n.subx, slot, slotw))
        }
        // T11: constant-index local_x(i) — the slot's width, like GET
        GETX => {
            let n = node.as_any().downcast_ref::<IRNodeSingle>()?;
            let idx = local_x_slot_index(&*n.subx, "GETX").ok()? as usize;
            match slot.get(idx) {
                Some(SlotTy::Int) => slotw(idx),
                _ => None,
            }
        }
        _ => node_int_width_generic(node, slot, slotw),
    }
}

/// The structural (non-slot) half of [`node_int_width`], shared by both
/// entry points.
pub(crate) fn node_int_width_generic(
    node: &dyn IRNode,
    slot: &[SlotTy],
    slotw: &dyn Fn(usize) -> Option<u32>,
) -> Option<u32> {
    let Ok(op) = Bytecode::try_from_u8(node.bytecode()) else {
        return None;
    };
    use Bytecode::*;
    match op {
        PTRUE | PFALSE => Some(1),
        EQ | NEQ | LT | GT | LE | GE | NOT | AND | OR | HASKEY => Some(1),
        // T9/T12: XLG and the type-test predicates yield Bool
        XLG | TNIL | TIS | TLIST | TMAP => Some(1),
        // T12: TID yields the type id as a U8 scalar
        TID => Some(8),
        // T1: SQRT/SQRTUP keep the operand's width (sqrt_*_checked casts
        // the result back to the input value's own type)
        SQRT | SQRTUP => {
            let s = node.as_any().downcast_ref::<IRNodeSingle>()?;
            node_int_width_with(&*s.subx, slot, slotw)
        }
        // T13: `x as bool` yields a bool-ish int, exactly the comparison
        // family's width stance; the address cast is bytes-like (None)
        CTO => {
            let p = node.as_any().downcast_ref::<IRNodeParam1Single>()?;
            match p.para {
                b if b == crate::value::ValueTy::Bool as u8 => Some(1),
                _ => None,
            }
        }
        P0 | P1 | P2 | P3 | PU8 => Some(8),
        PU16 => Some(16),
        CU8 => Some(8),
        CU16 => Some(16),
        CU32 => Some(32),
        CU64 => Some(64),
        // task 3: a u128 value is a (lo, hi) u64 pair on the vstack; the
        // width flows through the same oracle so arithmetic/slots/casts
        // dispatch on it
        CU128 => Some(128),
        BYTE => Some(8),
        SIZE => Some(16),
        LENGTH => Some(32),
        // T17: the popped element carries the receiver slot's fixed
        // element width (the arena cells keep one width per slot); the
        // slot-width lookup answers a List slot with its element width.
        TAKEFIRST | TAKELAST => {
            let s = node.as_any().downcast_ref::<IRNodeSingle>()?;
            let idx = slot_get_index(&*s.subx)? as usize;
            match slot.get(idx) {
                Some(SlotTy::List) => slotw(idx),
                _ => None,
            }
        }
        // task 7: a heap uint read's width is its marker's uint type —
        // the interpreter materializes U8..U128, so downstream `as bytes`
        // and the narrow-width overflow faces must see the same width.
        // HREADU's u8 marker reaches uty 0..3 only; HREADUL's u16 marker
        // also encodes u128 (uty 4). uty 5..7 (HREADUL only) map to no
        // uint type — the oracle returns None (the same static-unknown
        // stance as a bool-ish flow) and the lowering arm rejects.
        HREADU => {
            let p = node.as_any().downcast_ref::<IRNodeParam1>()?;
            heap_uint_len((p.para >> 6) as u64).map(|b| (b * 8) as u32)
        }
        HREADUL => {
            let p = node.as_any().downcast_ref::<IRNodeParam2>()?;
            let mark = u16::from_be_bytes(p.para) as u64;
            heap_uint_len(mark >> 13).map(|b| (b * 8) as u32)
        }
        // B2 task 4: an item_get's width is the RECEIVER SLOT's fixed
        // element width (the lookup answers List slots with `ew`; a None
        // answer falls back to the legacy uniform-u64 face exactly like a
        // bool-ish value)
        ITEMGET => {
            let d = node.as_any().downcast_ref::<IRNodeDouble>()?;
            let idx = slot_get_index(&*d.subx)? as usize;
            match slot.get(idx) {
                Some(SlotTy::List) => slotw(idx),
                // T16: a bytes-element list or a Bytes-valued map has no
                // uint width; a uint-valued map answers its fixed width
                Some(SlotTy::Map(MapValKind::Uint(w))) => Some(*w),
                Some(SlotTy::Map(_)) | Some(SlotTy::ListBytes) => None,
                _ => None,
            }
        }
        ADD | SUB | MUL | DIV | MOD | POW | MAX | MIN | ABSDIFF | DIVUP | DIVEXACT | BSHL
        | BSHR | BXOR | BOR | BAND => {
            let d = node.as_any().downcast_ref::<IRNodeDouble>()?;
            widen2(
                node_int_width_with(&*d.subx, slot, slotw),
                node_int_width_with(&*d.suby, slot, slotw),
            )
        }
        CLAMP => {
            let t = node.as_any().downcast_ref::<IRNodeTriple>()?;
            node_int_width_with(&*t.subx, slot, slotw)
        }
        // kehuobu 8 MULDIV: the interpreter widens the three operands
        // (arithmetic_args3) and casts the quotient back to that width.
        MULDIV | MULDIVUP => {
            let t = node.as_any().downcast_ref::<IRNodeTriple>()?;
            widen2(
                widen2(
                    node_int_width_with(&*t.subx, slot, slotw),
                    node_int_width_with(&*t.suby, slot, slotw),
                ),
                node_int_width_with(&*t.subz, slot, slotw),
            )
        }
        // T3 MULADD/MULSUB: same three-way widen (arithmetic_args3); the
        // u256 intermediate is internal — mul_xy_addsub_z_fit_u128 casts the
        // u128-fit result back to this common width.
        MULADD | MULSUB => {
            let t = node.as_any().downcast_ref::<IRNodeTriple>()?;
            widen2(
                widen2(
                    node_int_width_with(&*t.subx, slot, slotw),
                    node_int_width_with(&*t.suby, slot, slotw),
                ),
                node_int_width_with(&*t.subz, slot, slotw),
            )
        }
        // T2 ADDMOD/MULMOD: same three-way widen (arithmetic_args3 zeroes
        // every operand up to the max width; the modulus result is < z, so
        // the cast back to this width always fits).
        ADDMOD | MULMOD => {
            let t = node.as_any().downcast_ref::<IRNodeTriple>()?;
            widen2(
                widen2(
                    node_int_width_with(&*t.subx, slot, slotw),
                    node_int_width_with(&*t.suby, slot, slotw),
                ),
                node_int_width_with(&*t.subz, slot, slotw),
            )
        }
        // T26 FIN2: arithmetic_args2 widens both operands; the kernel result
        // casts back to that common width (cast_uint_result2).
        FIN2 => {
            let n = node.as_any().downcast_ref::<IRNodeParam1Double>()?;
            widen2(
                node_int_width_with(&*n.subx, slot, slotw),
                node_int_width_with(&*n.suby, slot, slotw),
            )
        }
        // T26 FIN3: the three-way widen — EXCEPT u64_mad (id 22): the
        // interpreter's triop_fin special case keeps the ORIGINAL base (x)
        // width as both the promotion sample and the result width
        // (instruction.rs:43-54), no common-width lift.
        FIN3 => {
            let n = node.as_any().downcast_ref::<IRNodeParam1Triple>()?;
            if n.para == 22 {
                node_int_width_with(&*n.subx, slot, slotw)
            } else {
                widen2(
                    widen2(
                        node_int_width_with(&*n.subx, slot, slotw),
                        node_int_width_with(&*n.suby, slot, slotw),
                    ),
                    node_int_width_with(&*n.subz, slot, slotw),
                )
            }
        }
        // T26 FINPOW3: the three-way widen (arithmetic_args3 → rpow's result
        // casts back to the common width).
        FINPOW3 => {
            let n = node.as_any().downcast_ref::<IRNodeParam1Triple>()?;
            widen2(
                widen2(
                    node_int_width_with(&*n.subx, slot, slotw),
                    node_int_width_with(&*n.suby, slot, slotw),
                ),
                node_int_width_with(&*n.subz, slot, slotw),
            )
        }
        // T26 FIN4: the four-way widen (arithmetic_args4).
        FIN4 => {
            let n = node.as_any().downcast_ref::<IRNodeParam1Quad>()?;
            widen2(
                widen2(
                    node_int_width_with(&*n.subx, slot, slotw),
                    node_int_width_with(&*n.suby, slot, slotw),
                ),
                widen2(
                    node_int_width_with(&*n.subz, slot, slotw),
                    node_int_width_with(&*n.subw, slot, slotw),
                ),
            )
        }
        // T26 FINP3/FINP4: the predicates return Value::bool — the same
        // canonical 0/1 byte as the comparison family.
        FINP3 | FINP4 => Some(1),
        CHOOSE | IRIFR => {
            let n = node.as_any().downcast_ref::<IRNodeTriple>()?;
            widen2(
                node_int_width_with(&*n.suby, slot, slotw),
                node_int_width_with(&*n.subz, slot, slotw),
            )
        }
        // item 10: INC/DEC keeps the operand's own width (the interpreter's
        // Value::inc/dec are checked ops on the value's own type — U8 + n
        // stays U8; no widening, probed)
        INC | DEC => {
            let n = node.as_any().downcast_ref::<IRNodeParam1Single>()?;
            node_int_width_with(&*n.subx, slot, slotw)
        }
        IRBLOCK | IRBLOCKR | IRLIST => {
            let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
            match arr.subs.last() {
                Some(last) if last.hasretval() => node_int_width_with(&**last, slot, slotw),
                _ => None,
            }
        }
        _ => None,
    }
}

/// A8 (survey arith.md): the per-variant amortization threshold for the
/// shared sqrt routines. Recorded economics (static instruction slots,
/// the same unit the size baseline counts):
///
/// | variant      | inline/site | site (sd+jal+ld) | routine body |
/// |--------------|-------------|------------------|--------------|
/// | sqrt64 floor | 11          | 3                | 19           |
/// | sqrt64 ceil  | 14          | 3                | 22           |
/// | sqrt128 floor| 14..15      | 5                | 26           |
/// | sqrt128 ceil | 24..25      | 5                | 36           |
///
/// Break-evens (routine + N·site < N·inline): sqrt64 floor 11N vs
/// 19+3N → N ≥ 3 (a 2-site body would REGRESS by 3, exactly the A9
/// MUL128 precedent); sqrt64 ceil 14N vs 22+3N → even at 2, −11 at 3;
/// sqrt128 floor 15N vs 26+5N → N ≥ 3 (−4); sqrt128 ceil 25N vs 36+5N →
/// −4 already at 2. A single gate at 3 (the MUL128_ROUTINE_MIN_SITES /
/// FIN_ROUTINE_MIN_SITES precedent) never regresses on any variant and
/// forfeits only the small 2-site ceil wins (−4 at most), so the gate is
/// 3 — NOT the survey sketch's optimistic per-site sketch of 2.
pub(crate) const SQRT_ROUTINE_MIN_SITES: usize = 3;

/// A8: the body's STATIC per-variant sqrt site counts
/// (sqrt64-floor, sqrt64-ceil, sqrt128-floor, sqrt128-ceil). Mirrors the
/// emit sites — the single SQRT|SQRTUP dispatch in emit/eval.rs routes to
/// `emit_sqrt64` (w ∈ 8..=64) or `emit_sqrt128` (w == 128), and the ceil
/// tail rides the SQRTUP op — and must be kept in sync with them. There
/// are no compound/XOP sqrt fragments (LxOp carries only Add/Sub/Mul/Div),
/// so the plain children() walk sees every site. A width the emitter
/// rejects (not a statically sized uint) emits nothing — not counted.
/// A pure IR function (the D2/D3/A9 construction-time gate rule): the
/// probe pass and every relaxation pass see identical values, and the
/// frame layout never depends on the count directly (the 64-byte
/// workspace it reserves is gated by the derived booleans, which are
/// stable across passes).
pub(crate) fn body_sqrt_site_counts(
    nodes: &[Box<dyn IRNode>],
    slot: &[SlotTy],
    slotw: &[Option<u32>],
    ew: &[u32],
) -> (usize, usize, usize, usize) {
    fn walk(
        n: &dyn IRNode,
        slot: &[SlotTy],
        slotw: &[Option<u32>],
        ew: &[u32],
        acc: &mut (usize, usize, usize, usize),
    ) {
        if let Some(w) = n.as_any().downcast_ref::<IRNodeWrapOne>() {
            return walk(&*w.node, slot, slotw, ew, acc);
        }
        if let Ok(op) = Bytecode::try_from_u8(n.bytecode())
            && matches!(op, Bytecode::SQRT | Bytecode::SQRTUP)
        {
            match node_int_width(n, slot, slotw, ew) {
                Some(128) => {
                    if op == Bytecode::SQRTUP {
                        acc.3 += 1;
                    } else {
                        acc.2 += 1;
                    }
                }
                Some(w) if (8..=64).contains(&w) => {
                    if op == Bytecode::SQRTUP {
                        acc.1 += 1;
                    } else {
                        acc.0 += 1;
                    }
                }
                _ => {}
            }
        }
        for c in children(n) {
            walk(c, slot, slotw, ew, acc);
        }
    }
    let mut acc = (0usize, 0usize, 0usize, 0usize);
    for n in nodes {
        walk(n.as_ref(), slot, slotw, ew, &mut acc);
    }
    acc
}
