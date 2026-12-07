use super::*;

/// P3-V2IMPL: the list side of a `FramePlan` — `kind` is index-aligned with
/// slots; `lits` carries the compile-time element values of `Rodata`
/// tables (empty for the other kinds; T19: one full u128 per element, the
/// low `stride` bytes are materialized little-endian at emit time); `ew`
/// is each slot's fixed ELEMENT WIDTH in bits (8/16/32/64/128; 0 = unset —
/// B2 task 4: a list stores one element type, fixed by its creation
/// literals or its first appended / item-set value, and every later store
/// must match).
#[derive(Debug, Clone, Default)]
pub(crate) struct ListPlanData {
    pub(crate) kind: Vec<ListKind>,
    pub(crate) lits: Vec<Vec<u128>>,
    pub(crate) ew: Vec<u32>,
    /// T16: slot is a map-produced Bytes-element list (KEYS / a Bytes-
    /// valued VALUES). Index-aligned with slots; false elsewhere.
    #[allow(dead_code)]
    pub(crate) bytes_elem: Vec<bool>,
}

/// Every child of `node` in evaluation order.
pub(crate) fn children(node: &dyn IRNode) -> Vec<&dyn IRNode> {
    fn push_box<'a>(out: &mut Vec<&'a dyn IRNode>, b: &'a dyn IRNode) {
        out.push(b);
    }
    let any = node.as_any();
    let mut out = Vec::new();
    if let Some(n) = any.downcast_ref::<IRNodeWrapOne>() {
        push_box(&mut out, &*n.node);
    } else if let Some(n) = any.downcast_ref::<IRNodeTyped>() {
        // C3-R1: the struct L1 sideband is transparent — its whole shape is
        // the wrapped node (the `l1` sideband is compile-time metadata, not
        // a child).
        push_box(&mut out, &*n.node);
    } else if let Some(n) = any.downcast_ref::<IRNodeConstRef>() {
        // C8: a named-constant reference is byte-transparent — its only
        // child is the const's own push+cast chain.
        push_box(&mut out, &*n.node);
    } else if let Some(n) = any.downcast_ref::<IRNodeFieldRead>() {
        // C3-R1: the field read's executable form is the `read` subtree; it
        // already contains the receiver (`base` is the parser's write-back
        // clone of the same content). Walking `base` too would double-count
        // every slot event, so the coverage contract is content-based (the
        // D16-a test walks `read` and matches `base` by print()).
        push_box(&mut out, &*n.read);
    } else if let Some(n) = any.downcast_ref::<IRNodeSingle>() {
        push_box(&mut out, &*n.subx);
    } else if let Some(n) = any.downcast_ref::<IRNodeDouble>() {
        push_box(&mut out, &*n.subx);
        push_box(&mut out, &*n.suby);
    } else if let Some(n) = any.downcast_ref::<IRNodeTriple>() {
        push_box(&mut out, &*n.subx);
        push_box(&mut out, &*n.suby);
        push_box(&mut out, &*n.subz);
    } else if let Some(n) = any.downcast_ref::<IRNodeParam1Double>() {
        // T26 FIN2: the fin call's argv subtrees are plain expressions —
        // every walk (slot typing, Nil tracking, width joins, the u256
        // scan) must see them like any other op's operands.
        push_box(&mut out, &*n.subx);
        push_box(&mut out, &*n.suby);
    } else if let Some(n) = any.downcast_ref::<IRNodeParam1Triple>() {
        // T26 FIN3/FINP3/FINPOW3 (same shape family)
        push_box(&mut out, &*n.subx);
        push_box(&mut out, &*n.suby);
        push_box(&mut out, &*n.subz);
    } else if let Some(n) = any.downcast_ref::<IRNodeParam1Quad>() {
        // T26 FIN4/FINP4 (same shape family)
        push_box(&mut out, &*n.subx);
        push_box(&mut out, &*n.suby);
        push_box(&mut out, &*n.subz);
        push_box(&mut out, &*n.subw);
    } else if let Some(n) = any.downcast_ref::<IRNodeParamsSingle>() {
        push_box(&mut out, &*n.subx);
    } else if let Some(n) = any.downcast_ref::<IRNodeParam1Single>() {
        push_box(&mut out, &*n.subx);
    } else if let Some(n) = any.downcast_ref::<IRNodeParam2Single>() {
        push_box(&mut out, &*n.subx);
    } else if let Some(n) = any.downcast_ref::<IRNodeArray>() {
        for s in &n.subs {
            push_box(&mut out, &**s);
        }
    } else if let Some(n) = any.downcast_ref::<IRNodeSpliceBody>() {
        // WP-C splice blocks never reach a kernel body (kernels carry no
        // compilation unit), but the coverage contract is type-complete:
        // if a splice-shaped tree ever reaches this backend, the walk must
        // still see its subs.
        for s in &n.subs {
            push_box(&mut out, &**s);
        }
    } else if let Some(n) = any.downcast_ref::<IRNodeSpliceRet>() {
        push_box(&mut out, &*n.node);
    } else if let Some(n) = any.downcast_ref::<IRNodeQuint>() {
        for s in [&n.suba, &n.subb, &n.subc, &n.subd, &n.sube] {
            push_box(&mut out, &**s);
        }
    } else if let Some(n) = any.downcast_ref::<IRNodeQuad>() {
        for s in [&n.subx, &n.suby, &n.subz, &n.subw] {
            push_box(&mut out, &**s);
        }
    }
    out
}

/// C3-R1 (CHANGES C3 / D16-a): see through the struct-lowering wrapper set.
/// `IRNodeTyped` (the L1 sideband, plan §8.6 item 3) and `IRNodeFieldRead`
/// (the §8.10 field-read lowering) delegate `bytecode()`/`subs()` to an
/// inner node but are opaque to `as_any()` — before C3-R1 every shape-
/// sensitive downcast in this backend rejected a translatable struct form
/// with "shape unexpected" (RV64-AUDIT §2, probes p1–p9). The shape view is
/// the delegate: `IRNodeTyped.node` / `IRNodeFieldRead.read`. The wrapper's
/// own `hasretval()` may DIFFER from the inner's (a decode guard wraps a
/// statement-shaped block but honestly declares its kept value), so callers
/// that consult retvals must capture `node.hasretval()` BEFORE this unwrap.
pub(crate) fn shape_view(node: &dyn IRNode) -> &dyn IRNode {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return shape_view(&*w.node);
    }
    // C8: a named-constant reference delegates its whole shape to the
    // const's push+cast chain (byte-transparent marker).
    if let Some(cr) = node.as_any().downcast_ref::<IRNodeConstRef>() {
        return shape_view(&*cr.node);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return shape_view(&*f.read);
    }
    node
}

/// Pre-pass result: slot types + whether each slot must be zero-initialized
/// (a slot whose first touch is a read, or whose first write sits under a
/// conditional, must be zeroed; `var x = 0` prologues disappear otherwise)
/// + the P3-V2IMPL list storage plan.
pub(crate) struct FramePlan {
    pub(crate) slot: Vec<SlotTy>,
    pub(crate) needs_zero: Vec<bool>,
    pub(crate) list: ListPlanData,
    /// P3-PAIRPKG: remove/insert pair marks (Root on the REMOVE statement,
    /// Skip on the INSERT sibling) — produced by the same plan() sequence
    /// walk, consumed by the lowering's statement dispatch.
    pub(crate) pair: PairPlan,
    /// Task-1 width model: per-slot joined uint widths (None = a bool-ish
    /// value can flow in; consumers keep the legacy uniform-u64 behavior).
    pub(crate) slot_w: Vec<Option<u32>>,
    /// narrow-PUT face: slots whose `as bytes` view must follow the LAST
    /// assignment's width (the write sites carry mixed static widths) — the
    /// lowering keeps a 1-byte runtime width shadow in the frame for each
    /// of them (semantics ground truth in the DynW doc on
    /// [`join_slot_widths`]).
    pub(crate) dyn_w: Vec<bool>,
    /// Task 7: the admitted single constant HGROW's segment count (the
    /// frame reserves and zero-fills `seg × Heap::SEGLEN` bytes for the
    /// heap block, plus the grown-flag word). None = no heap_grow in the
    /// body (heap reads/writes then face a length-0 heap: everything but
    /// the empty read traps HeapError(44) at runtime, exactly like the
    /// interpreter before its first grow).
    pub(crate) heap: Option<u8>,
}

/* ------------------------------------------------------------------ */
/* P3-V2IMPL: compo-list v2 shape analysis (plan() = single source of  */
/* truth for admit/reject/lower-data; doc 74 E3/E6, doc 73 E7/E8).     */
/* ------------------------------------------------------------------ */

/// The source shape of a list-creating `PUT`: `[]`/`new_list()` (a bare
/// NEWLIST leaf) or `[e0..eN-1]` (the `[elements…, count, PACKLIST]` IRLIST
/// wrapper built by `context.rs build_list_node`). Returns the element
/// array + count for the PACKLIST form.
pub(crate) enum ListCreate<'a> {
    NewList,
    PackList { arr: &'a IRNodeArray, n: u64 },
}

pub(crate) fn list_create_src(node: &dyn IRNode) -> Option<ListCreate<'_>> {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return list_create_src(&*w.node);
    }
    // C3-R1: a struct creation is IRNodeTyped(IRList[elems…, N, PACKLIST])
    // — the wrapper view exposes the creation shape (the PUT arm routes a
    // `var q = ref S { .. }` binding through the same PackList path as a
    // plain list literal).
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return list_create_src(&*n.node);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return list_create_src(&*f.read);
    }
    let op = Bytecode::try_from_u8(node.bytecode()).ok()?;
    match op {
        Bytecode::NEWLIST => {
            node.as_any().downcast_ref::<IRNodeLeaf>()?;
            Some(ListCreate::NewList)
        }
        Bytecode::IRLIST => {
            let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
            // [..., count_literal, PACKLIST]: the wrapper must have ≥2 subs,
            // the last is the PACKLIST marker leaf, the second-to-last the
            // element count literal, and the count must equal the number of
            // element subs in front of it.
            if arr.subs.len() < 2 {
                return None;
            }
            let last = &*arr.subs[arr.subs.len() - 1];
            let pack = last.as_any().downcast_ref::<IRNodeLeaf>()?;
            if pack.inst != Bytecode::PACKLIST {
                return None;
            }
            let cnt = &*arr.subs[arr.subs.len() - 2];
            let v = crate::lang::ir_literal_value(cnt).ok().flatten()?;
            let n = v.extract_u128().ok()?;
            if n != (arr.subs.len() - 2) as u128 {
                return None;
            }
            if n > u64::MAX as u128 {
                return None;
            }
            Some(ListCreate::PackList { arr, n: n as u64 })
        }
        _ => None,
    }
}

/// C3-B2 R3: the value-form struct assembly pair inside a statement
/// array — `[e0..eN-1, count, PACKLIST, ITEMCAT]` (the §8.10 construction
/// lowering, expr.rs parse_struct_construction / build_ref_freeze). The
/// rv64 backend folds the pair into one native bytes build (audit §5.3b):
/// the fresh PACKLIST result is a stack value the slot model cannot
/// represent, and the ITEMCAT arm needs a list-slot receiver — neither
/// exists on this chain. Returns (pack_pos, n) — the PACKLIST marker's
/// sub index and the element count.
///
/// Shape law: the element run ALWAYS starts at the array head (both
/// producers build `subs = fields…, count, PACKLIST, ITEMCAT`), so the
/// count literal ties the fold to the whole array prefix through a
/// conservative STACK-EFFECT simulation (see [`assembly_stack_effect`]):
/// the region's net push count must equal the literal. A post-assembly
/// tail (the C1/D3-a `DUP; SIZE; PU8 255; LE; AST` total assert, always
/// inserted on
/// the merged branch) breaks nothing: the fold consumes only
/// `[0..=pack_pos+1)`, the assert subs walk and emit normally on the
/// folded value. An unmodeled prefix (a shape the simulator refuses)
/// fails the tie and the array falls through to the canonical
/// per-opcode rejects — never mis-consumed.
pub(crate) fn packcat_fold_parts(subs: &[Box<dyn IRNode>]) -> Option<(usize, u64)> {
    // the pair (count, PACKLIST, ITEMCAT) needs 3 subs behind the
    // smallest one-element run
    if subs.len() < 4 {
        return None;
    }
    for j in 1..subs.len().saturating_sub(1) {
        // non-leaf subs (every element is one) just fail this position —
        // the scan continues, it does NOT abort the function
        let Some(pack) = subs[j].as_any().downcast_ref::<IRNodeLeaf>() else {
            continue;
        };
        if pack.inst != Bytecode::PACKLIST {
            continue;
        }
        let Some(cat) = subs[j + 1].as_any().downcast_ref::<IRNodeLeaf>() else {
            continue;
        };
        if cat.inst != Bytecode::ITEMCAT {
            continue;
        }
        let cnt = &*subs[j - 1];
        let v = crate::lang::ir_literal_value(cnt).ok().flatten()?;
        let Some(n) = v.extract_u128().ok() else {
            return None;
        };
        if n == 0 || n > u64::MAX as u128 {
            return None;
        }
        // the region's net stack effect must equal the pack's element
        // count (the count literal counts STACK VALUES, not subs — a
        // varlen field's D-S18 frame segment nets zero over its value)
        let mut eff = 0i64;
        for e in &subs[..j - 1] {
            eff += assembly_stack_effect(&**e)?;
        }
        if eff != n as i64 {
            return None;
        }
        return Some((j, n as u64));
    }
    None
}

/// The conservative net stack effect of one assembly-region sub (values
/// pushed minus consumed), RECURSIVE — a cast single wraps a whole value
/// expression whose own pushes count. `None` = unmodeled — the fold
/// refuses (the array then hits the canonical per-opcode rejects). Only
/// the shapes the §8.10 producers emit are modeled; everything else
/// stays outside the fold's reach (fail-safe, no wrong-consumption).
fn assembly_stack_effect(node: &dyn IRNode) -> Option<i64> {
    use Bytecode::*;
    let node = fuse_unwrap(node);
    if node
        .as_any()
        .downcast_ref::<crate::ir::IRNodeEmpty>()
        .is_some()
    {
        return Some(0);
    }
    // C3-B2 S1: a fold-shaped construction array nets +1 (the folded
    // bytes value) — a NESTED construction as another fold's field
    // value (Wrap { p: Point { .. }, .. }); the inner fold evaluates
    // through the same emit path and yields exactly one descriptor
    if let Some(arr) = node.as_any().downcast_ref::<IRNodeArray>()
        && arr.inst == Bytecode::IRLIST
        && packcat_fold_parts(&arr.subs).is_some()
    {
        return Some(1);
    }
    let op = Bytecode::try_from_u8(node.bytecode()).ok()?;
    // one-sub shapes first (the cast family preserves height; PUT binds
    // its value away)
    if let Some(sg) = node.as_any().downcast_ref::<IRNodeSingle>() {
        let inner = assembly_stack_effect(&*sg.subx)?;
        return match op {
            CU8 | CU16 | CU32 | CU64 | CU128 | CBYTES | CTO | SIZE | ITEMCAT => Some(inner),
            _ => None,
        };
    }
    if let Some(p1) = node.as_any().downcast_ref::<IRNodeParam1Single>() {
        let inner = assembly_stack_effect(&*p1.subx)?;
        return match op {
            GET => Some(inner + 1),
            PUT => Some(inner - 1),
            _ => None,
        };
    }
    if node.as_any().downcast_ref::<IRNodeParam1>().is_some() {
        return match op {
            PU8 | PU16 => Some(1),
            GET => Some(1),
            DUPN | ROLL => Some(0),
            _ => None,
        };
    }
    if node
        .as_any()
        .downcast_ref::<crate::ir::IRNodeParams>()
        .is_some()
    {
        return match op {
            PBUF | PBUFL | PNBUF => Some(1),
            _ => None,
        };
    }
    // two-sub shapes: two in, one out
    if let Some(db) = node.as_any().downcast_ref::<IRNodeDouble>() {
        let x = assembly_stack_effect(&*db.subx)?;
        let y = assembly_stack_effect(&*db.suby)?;
        return match op {
            CAT | BYTE | ADD | SUB | MUL | DIV | EQ | NEQ | LT | LE | GT | GE | AND | OR
            | ITEMGET => Some(x + y - 1),
            _ => None,
        };
    }
    // three-sub shapes: three in, one out
    if let Some(tr) = node.as_any().downcast_ref::<IRNodeTriple>() {
        let x = assembly_stack_effect(&*tr.subx)?;
        let y = assembly_stack_effect(&*tr.suby)?;
        let z = assembly_stack_effect(&*tr.subz)?;
        return match op {
            CUT | BUFSET => Some(x + y + z - 2),
            _ => None,
        };
    }
    // bare leaves: the stack-machine ops the producers emit
    if node.as_any().downcast_ref::<IRNodeLeaf>().is_some() {
        return match op {
            P0 | P1 | P2 | P3 | PTRUE | PFALSE | DUP => Some(1),
            GET0 | GET1 | GET2 | GET3 => Some(1),
            SWAP => Some(0),
            CAT | BYTE | POP | AST | REQ | ADD | SUB | MUL | DIV | EQ | NEQ | LT | LE | GT | GE => {
                Some(-1)
            }
            _ => None,
        };
    }
    None
}

/// One region sub of a foldable assembly: a value expression (evaluated
/// as-is) or a D-S18 frame segment (the varlen field's `len8 ++ data`
/// framing, consumed natively by the fold's emission).
pub(crate) enum RegionOp {
    Value(usize),
    FrameSeg(usize),
}

/// C3-B2 S1 + B3 (S5 residue): the body-level A-family decode guard block
/// — the `as`-decode twin of `build_entry_decode_guard`'s FIXED-layout
/// sequence (expr.rs): the head `[wire; DUP; SIZE∅; PU8 size; EQ; AST∅]`
/// (6 subs; the producers push the size as PU8/PU16 and the assert tail as
/// a noret single over Empty), then at FULL strength (L2+, registration
/// row A) zero or more eager address-CTO units
/// `[DUP; PU8 off; PU8 21; CUT; CTO p1-hr Address; POP∅]` (6 each) and
/// zero or more C5-4 bool normalization units
/// `[DUP; PU8 off; PU8 1; CUT; PU8 0; BYTE; PU8 1; LE∅∅; AST∅]` (9 each).
/// The guard validates the wire in place: its VALUE is the input wire
/// itself (the wrapper IRNodeTyped carries hrtv). The varlen temp-slot
/// walk stays outside this recognizer (the S5 walk family) — it refuses
/// and the array falls to the directed boundary reject.
pub(crate) fn decode_guard_block_parts(
    node: &dyn IRNode,
) -> Option<(&dyn IRNode, u64, Vec<u64>, Vec<u64>)> {
    let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
    if !matches!(
        arr.inst,
        Bytecode::IRLIST | Bytecode::IRBLOCK | Bytecode::IRBLOCKR
    ) || arr.subs.len() < 6
    {
        return None;
    }
    let v = &*arr.subs[0];
    if !arr.subs[1]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst == Bytecode::DUP)
        .unwrap_or(false)
    {
        return None;
    }
    if !arr.subs[2]
        .as_any()
        .downcast_ref::<IRNodeSingle>()
        .map(|sg| {
            sg.inst == Bytecode::SIZE
                && sg
                    .subx
                    .as_any()
                    .downcast_ref::<crate::ir::IRNodeEmpty>()
                    .is_some()
        })
        .unwrap_or(false)
    {
        return None;
    }
    let size = crate::lang::ir_literal_value(&*arr.subs[3])
        .ok()
        .flatten()
        .and_then(|v| v.extract_u128().ok())
        .and_then(|v| u64::try_from(v).ok())?;
    // the EQ is the stack-machine compare encoded as a Double over two
    // empties (eq_node, expr.rs) — the empties are operand slots the
    // stack fills at run time
    if !arr.subs[4]
        .as_any()
        .downcast_ref::<IRNodeDouble>()
        .map(|d| {
            d.inst == Bytecode::EQ
                && d.subx
                    .as_any()
                    .downcast_ref::<crate::ir::IRNodeEmpty>()
                    .is_some()
                && d.suby
                    .as_any()
                    .downcast_ref::<crate::ir::IRNodeEmpty>()
                    .is_some()
        })
        .unwrap_or(false)
    {
        return None;
    }
    if arr.subs[5].bytecode() != Bytecode::AST as u8 || arr.subs[5].hasretval() {
        return None;
    }
    let literal = |j: usize| -> Option<u64> {
        crate::lang::ir_literal_value(&*arr.subs[j])
            .ok()
            .flatten()
            .and_then(|v| v.extract_u128().ok())
            .and_then(|v| u64::try_from(v).ok())
    };
    let is_leaf = |j: usize, inst: Bytecode| -> bool {
        arr.subs
            .get(j)
            .and_then(|s| s.as_any().downcast_ref::<IRNodeLeaf>())
            .map(|l| l.inst == inst)
            .unwrap_or(false)
    };
    let noret_ast = |j: usize| -> bool {
        arr.subs
            .get(j)
            .map(|s| s.bytecode() == Bytecode::AST as u8 && !s.hasretval())
            .unwrap_or(false)
    };
    // eager address-CTO units (full strength, L2+ — §9.6=A): the CUT slice
    // width must be exactly an address (the CTO re-checks 21 at run time;
    // any other declared width could never pass)
    let mut addrs: Vec<u64> = Vec::new();
    let mut j = 6;
    while is_leaf(j, Bytecode::DUP) {
        let off = literal(j + 1)?;
        let w = literal(j + 2)?;
        if w == 1 {
            // the bool units follow (the builder emits addresses first) —
            // hand the run over to the bool walk
            break;
        }
        if w != field::Address::SIZE as u64 {
            return None; // neither an address nor a bool unit — refuse
        }
        if !is_leaf(j + 3, Bytecode::CUT) {
            return None;
        }
        if !arr
            .subs
            .get(j + 4)
            .and_then(|s| s.as_any().downcast_ref::<IRNodeParam1Single>())
            .map(|p| {
                p.inst == Bytecode::CTO
                    && p.hrtv
                    && p.para == crate::ValueTy::Address as u8
                    && p.subx
                        .as_any()
                        .downcast_ref::<crate::ir::IRNodeEmpty>()
                        .is_some()
            })
            .unwrap_or(false)
        {
            return None;
        }
        if !is_leaf(j + 5, Bytecode::POP) {
            return None;
        }
        addrs.push(off);
        j += 6;
    }
    // C5-4 bool normalization units (full strength, L2+)
    let mut bools: Vec<u64> = Vec::new();
    while is_leaf(j, Bytecode::DUP) {
        let off = literal(j + 1)?;
        let w = literal(j + 2)?;
        if w != 1 {
            return None; // a bool leaf is one canonical byte
        }
        if !is_leaf(j + 3, Bytecode::CUT)
            || literal(j + 4) != Some(0)
            || !is_leaf(j + 5, Bytecode::BYTE)
            || literal(j + 6) != Some(1)
        {
            return None;
        }
        if !arr
            .subs
            .get(j + 7)
            .and_then(|s| s.as_any().downcast_ref::<IRNodeDouble>())
            .map(|d| {
                d.inst == Bytecode::LE
                    && d.subx
                        .as_any()
                        .downcast_ref::<crate::ir::IRNodeEmpty>()
                        .is_some()
                    && d.suby
                        .as_any()
                        .downcast_ref::<crate::ir::IRNodeEmpty>()
                        .is_some()
            })
            .unwrap_or(false)
        {
            return None;
        }
        if !noret_ast(j + 8) {
            return None;
        }
        bools.push(off);
        j += 9;
    }
    if j != arr.subs.len() {
        return None; // nothing trailing the modeled units
    }
    Some((v, size, addrs, bools))
}

/// C3-B3 R5 (+ the B3 S5 residue): the injected ENTRY decode guard run
/// (build_entry_decode_guard, FIXED layout) at subs[i] — the kernel
/// parameter's guard (armed at L3 only, ruling IV-1):
/// `[GET k; DUP; SIZE∅; PU8 n; EQ∅∅; AST∅]` (the C1/D-S12 total == W
/// check, 6 subs) followed by ZERO OR MORE eager address-CTO units
/// `[DUP; PU8 off; PU8 21; CUT; CTO p1-hr Address; POP∅]` (6 each — the
/// §9.6=A eager version check; the slice width must be exactly an
/// address), then ZERO OR MORE C5-4 bool normalization units
/// `[DUP; PU8 off; PU8 1; CUT; PU8 0; BYTE; PU8 1; LE∅∅; AST∅]` (9 each —
/// the field byte must be canonical 0/1), then the tail `[POP]` (1).
/// Returns (declared size, the address fields' offsets, the bool fields'
/// offsets, consumed sub count).
pub(crate) fn entry_guard_run_parts(
    subs: &[Box<dyn IRNode>],
    i: usize,
) -> Option<(u64, Vec<u64>, Vec<u64>, usize)> {
    let is_leaf = |j: usize, inst: Bytecode| -> bool {
        subs.get(j)
            .and_then(|s| s.as_any().downcast_ref::<IRNodeLeaf>())
            .map(|l| l.inst == inst)
            .unwrap_or(false)
    };
    let is_empty_single = |j: usize, inst: Bytecode| -> bool {
        subs.get(j)
            .and_then(|s| s.as_any().downcast_ref::<IRNodeSingle>())
            .map(|sg| {
                sg.inst == inst
                    && sg
                        .subx
                        .as_any()
                        .downcast_ref::<crate::ir::IRNodeEmpty>()
                        .is_some()
            })
            .unwrap_or(false)
    };
    let is_empty_double = |j: usize, inst: Bytecode| -> bool {
        subs.get(j)
            .and_then(|s| s.as_any().downcast_ref::<IRNodeDouble>())
            .map(|d| {
                d.inst == inst
                    && d.subx
                        .as_any()
                        .downcast_ref::<crate::ir::IRNodeEmpty>()
                        .is_some()
                    && d.suby
                        .as_any()
                        .downcast_ref::<crate::ir::IRNodeEmpty>()
                        .is_some()
            })
            .unwrap_or(false)
    };
    let is_noret_ast = |j: usize| -> bool {
        subs.get(j)
            .map(|s| s.bytecode() == Bytecode::AST as u8 && !s.hasretval())
            .unwrap_or(false)
    };
    let literal = |j: usize| -> Option<u64> {
        let node: &dyn IRNode = subs.get(j)?.as_ref();
        crate::lang::ir_literal_value(node)
            .ok()
            .flatten()
            .and_then(|v| v.extract_u128().ok())
            .and_then(|v| u64::try_from(v).ok())
    };
    // head: the slot GET (GET0..3 leaf variants or the high-slot Param1)
    match subs.get(i)? {
        s => {
            let view = fuse_unwrap(&**s);
            let known = view
                .as_any()
                .downcast_ref::<IRNodeLeaf>()
                .map(|l| {
                    matches!(
                        l.inst,
                        Bytecode::GET0 | Bytecode::GET1 | Bytecode::GET2 | Bytecode::GET3
                    )
                })
                .unwrap_or(false)
                || view
                    .as_any()
                    .downcast_ref::<IRNodeParam1Single>()
                    .map(|p| p.inst == Bytecode::GET)
                    .unwrap_or(false);
            if !known {
                return None;
            }
        }
    }
    let mut j = i + 1;
    if !is_leaf(j, Bytecode::DUP) {
        return None;
    }
    j += 1;
    if !is_empty_single(j, Bytecode::SIZE) {
        return None;
    }
    j += 1;
    let size = literal(j)?;
    if size == 0 || size > 65535 {
        return None;
    }
    j += 1;
    if !is_empty_double(j, Bytecode::EQ) {
        return None;
    }
    j += 1;
    if !is_noret_ast(j) {
        return None;
    }
    j += 1;
    // eager address-CTO units (§9.6=A; the L3 boundary) — the CUT slice
    // width must be exactly an address (the CTO re-checks 21 at run time;
    // any other declared width could never pass)
    let mut addrs: Vec<u64> = Vec::new();
    while is_leaf(j, Bytecode::DUP) {
        let off = literal(j + 1)?;
        let w = literal(j + 2)?;
        if w == 1 {
            // the bool units follow (the builder emits addresses first) —
            // hand the run over to the bool walk
            break;
        }
        if w != field::Address::SIZE as u64 {
            return None; // neither an address nor a bool unit — refuse
        }
        if !is_leaf(j + 3, Bytecode::CUT) {
            return None;
        }
        if !subs
            .get(j + 4)
            .and_then(|s| s.as_any().downcast_ref::<IRNodeParam1Single>())
            .map(|p| {
                p.inst == Bytecode::CTO
                    && p.hrtv
                    && p.para == crate::ValueTy::Address as u8
                    && p.subx
                        .as_any()
                        .downcast_ref::<crate::ir::IRNodeEmpty>()
                        .is_some()
            })
            .unwrap_or(false)
        {
            return None;
        }
        if !is_leaf(j + 5, Bytecode::POP) {
            return None;
        }
        addrs.push(off);
        j += 6;
    }
    // bool normalization units (C5-4; the L2+ constant domain)
    let mut bools: Vec<u64> = Vec::new();
    while is_leaf(j, Bytecode::DUP) {
        let off = literal(j + 1)?;
        let w = literal(j + 2)?;
        if w != 1 {
            return None; // a bool leaf is one canonical byte
        }
        if !is_leaf(j + 3, Bytecode::CUT)
            || literal(j + 4) != Some(0)
            || !is_leaf(j + 5, Bytecode::BYTE)
            || literal(j + 6) != Some(1)
            || !is_empty_double(j + 7, Bytecode::LE)
            || !is_noret_ast(j + 8)
        {
            return None;
        }
        bools.push(off);
        j += 9;
    }
    if !is_leaf(j, Bytecode::POP) {
        return None;
    }
    j += 1;
    Some((size, addrs, bools, j - i))
}

/// C1/D3-a: the assembly's assert tail at subs[i] — the dynamic-total
/// check the parser appends behind the ITEMCAT on the merged branch
/// (`DUP; SIZE∅; PU8 255; LE∅∅; AST∅`, 5 subs; the compile-proven
/// static-total case elides it). Pure stack ops — no slot events; the
/// fold consumes the run with one runtime compare against the folded
/// wire's length (the AST's interpreter fault is assert(1)).
pub(crate) fn assembly_assert_tail(subs: &[Box<dyn IRNode>], i: usize) -> bool {
    if i + 5 > subs.len() {
        return false;
    }
    if !subs[i]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst == Bytecode::DUP)
        .unwrap_or(false)
    {
        return false;
    }
    if !subs[i + 1]
        .as_any()
        .downcast_ref::<IRNodeSingle>()
        .map(|sg| {
            sg.inst == Bytecode::SIZE
                && sg
                    .subx
                    .as_any()
                    .downcast_ref::<crate::ir::IRNodeEmpty>()
                    .is_some()
        })
        .unwrap_or(false)
    {
        return false;
    }
    let n = crate::lang::ir_literal_value(&*subs[i + 2])
        .ok()
        .flatten()
        .and_then(|v| v.extract_u128().ok());
    if n != Some(255) {
        return false;
    }
    if !subs[i + 3]
        .as_any()
        .downcast_ref::<IRNodeDouble>()
        .map(|d| {
            d.inst == Bytecode::LE
                && d.subx
                    .as_any()
                    .downcast_ref::<crate::ir::IRNodeEmpty>()
                    .is_some()
                && d.suby
                    .as_any()
                    .downcast_ref::<crate::ir::IRNodeEmpty>()
                    .is_some()
        })
        .unwrap_or(false)
    {
        return false;
    }
    subs[i + 4].bytecode() == Bytecode::AST as u8 && !subs[i + 4].hasretval()
}

/// The D-S18 frame segment at subs[i]: the exact 5-shape unit the varlen
/// producers emit — `DUP; SIZE∅; CU8∅; SWAP; CAT` (the SIZE/CU8 singles
/// carry the push_empty sub).
pub(crate) fn ds18_frame_segment(subs: &[Box<dyn IRNode>], i: usize) -> bool {
    if i + 5 > subs.len() {
        return false;
    }
    if !subs[i]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst == Bytecode::DUP)
        .unwrap_or(false)
    {
        return false;
    }
    for (k, inst) in [(1usize, Bytecode::SIZE), (2usize, Bytecode::CU8)] {
        if !subs[i + k]
            .as_any()
            .downcast_ref::<IRNodeSingle>()
            .map(|sg| {
                sg.inst == inst
                    && sg
                        .subx
                        .as_any()
                        .downcast_ref::<crate::ir::IRNodeEmpty>()
                        .is_some()
            })
            .unwrap_or(false)
        {
            return false;
        }
    }
    if !subs[i + 3]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst == Bytecode::SWAP)
        .unwrap_or(false)
    {
        return false;
    }
    subs[i + 4]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst == Bytecode::CAT)
        .unwrap_or(false)
}

/// The foldable operation list over the region `subs[..region_end]`:
/// value expressions and D-S18 segments, nothing else (a bare stack leaf
/// outside a segment — the ref-freeze varlen chain's ITEMGET/PUT leaves —
/// refuses the fold; the array keeps the canonical per-opcode reject).
pub(crate) fn assembly_region_ops(
    subs: &[Box<dyn IRNode>],
    region_end: usize,
) -> Option<Vec<RegionOp>> {
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < region_end {
        if ds18_frame_segment(subs, i) {
            ops.push(RegionOp::FrameSeg(i));
            i += 5;
            continue;
        }
        // a bare stack-machine leaf (or an empty-sub single) outside a
        // segment is a producer this fold does not interpret
        let view = fuse_unwrap(&*subs[i]);
        let bare_stack_leaf = view.as_any().downcast_ref::<IRNodeLeaf>().is_some()
            && matches!(
                Bytecode::try_from_u8(view.bytecode()),
                Ok(Bytecode::CAT)
                    | Ok(Bytecode::BYTE)
                    | Ok(Bytecode::SWAP)
                    | Ok(Bytecode::DUP)
                    | Ok(Bytecode::POP)
                    | Ok(Bytecode::ITEMGET)
            );
        let empty_single = view.as_any().downcast_ref::<IRNodeSingle>().is_some()
            && view
                .as_any()
                .downcast_ref::<IRNodeSingle>()
                .map(|sg| {
                    sg.subx
                        .as_any()
                        .downcast_ref::<crate::ir::IRNodeEmpty>()
                        .is_some()
                })
                .unwrap_or(false);
        if bare_stack_leaf || empty_single {
            return None;
        }
        // the value's own net effect must be exactly +1 (a field value)
        if assembly_stack_effect(&*subs[i]) != Some(1) {
            return None;
        }
        ops.push(RegionOp::Value(i));
        i += 1;
    }
    Some(ops)
}

/// T16: the source shape of a map-creating `PUT`: `new_map()` (a bare
/// NEWMAP leaf) or `map{k0: v0, ..}` (the `[k0,v0,.., count, PACKMAP]`
/// IRLIST wrapper built by `expr.rs parse_map_literal`; `count` is the
/// TOTAL item count = 2 × pairs). Returns the item array + count.
pub(crate) enum MapCreate<'a> {
    NewMap,
    PackMap { arr: &'a IRNodeArray, n: u64 },
}

pub(crate) fn map_create_src(node: &dyn IRNode) -> Option<MapCreate<'_>> {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return map_create_src(&*w.node);
    }
    // C3-R1: same wrapper transparency as list_create_src.
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return map_create_src(&*n.node);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return map_create_src(&*f.read);
    }
    let op = Bytecode::try_from_u8(node.bytecode()).ok()?;
    match op {
        Bytecode::NEWMAP => {
            node.as_any().downcast_ref::<IRNodeLeaf>()?;
            Some(MapCreate::NewMap)
        }
        Bytecode::IRLIST => {
            let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
            if arr.subs.len() < 2 {
                return None;
            }
            let last = &*arr.subs[arr.subs.len() - 1];
            let pack = last.as_any().downcast_ref::<IRNodeLeaf>()?;
            if pack.inst != Bytecode::PACKMAP {
                return None;
            }
            let cnt = &*arr.subs[arr.subs.len() - 2];
            let v = crate::lang::ir_literal_value(cnt).ok().flatten()?;
            let n = v.extract_u128().ok()?;
            if n != (arr.subs.len() - 2) as u128 {
                return None;
            }
            if n % 2 != 0 || n > u64::MAX as u128 {
                return None;
            }
            Some(MapCreate::PackMap { arr, n: n as u64 })
        }
        _ => None,
    }
}

/// T16: is `t` a list storage class (uint-element or Bytes-element)?
pub(crate) fn is_list_slot(t: SlotTy) -> bool {
    matches!(t, SlotTy::List | SlotTy::ListBytes)
}

/// T16: is `t` a map descriptor slot?
pub(crate) fn is_map_slot(t: SlotTy) -> bool {
    matches!(t, SlotTy::Map(_))
}

/// T16: the map value species a slot currently carries (Unset = no write
/// reached it yet).
pub(crate) fn map_slot_kind(slot: &[SlotTy], idx: usize) -> MapValKind {
    match slot.get(idx) {
        Some(SlotTy::Map(k)) => *k,
        _ => MapValKind::Unset,
    }
}

/// B2 task 5: the compound item assignment `l[i] += v` — the parser lowers
/// it to `IRLIST[value, receiver, index, IRNodeBytecodes(DUPN 2; ITEMGET;
/// ROLL 3; op; ITEMSET), POP]` (lang::compound, RHS-first). The trailing
/// `POP` discards the container the write leaves, so the form is a
/// statement with no return value (like the local `XOP` path). The rv64
/// backend does NOT splice the raw fragment: it emits the equivalent
/// native sequence against the IR children (one evaluation of each
/// subtree, identical fault faces and order). Returns the value/receiver/
/// index subtrees and the arithmetic opcode when `node` is exactly that
/// shape (any other IRBYTECODE payload — i.e. a fragment rv64 cannot name
/// — stays on the generic path and rejects there).
pub(crate) fn compound_assign_parts(
    node: &dyn IRNode,
) -> Option<(&dyn IRNode, &dyn IRNode, &dyn IRNode, Bytecode)> {
    let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
    if arr.inst != Bytecode::IRLIST || arr.subs.len() != 5 {
        return None;
    }
    // subs[3] must be the exact compiler-generated item fragment
    let raw = arr.subs[3].as_any().downcast_ref::<IRNodeBytecodes>()?;
    let op = crate::lang::compound::item_compound_op(&raw.codes)?;
    // subs[4] must be the no-retval POP terminator discarding the container
    let tail = arr.subs[4].as_any().downcast_ref::<IRNodeLeaf>()?;
    if tail.inst != Bytecode::POP || tail.hrtv {
        return None;
    }
    Some((&*arr.subs[0], &*arr.subs[1], &*arr.subs[2], op))
}

/// T8: the high-slot local compound assignment `x op= v` (slot ≥ 64, no
/// `XOP` encoding) — the parser lowers it to `IRLIST[value,
/// IRNodeBytecodes(GET idx; SWAP; op; PUT idx)]` (lang::compound,
/// RHS-first). Like the item fragment above, the rv64 backend does NOT
/// splice the raw codes: the statement is consumed natively with exactly
/// the `XOP` semantics (value evaluates first, then the old slot value is
/// read, the arithmetic applied and the result written back — the
/// interpreter's fragment execution `GET; SWAP; op; PUT` is the same
/// read/modify/write). Returns the value subtree, the slot index and the
/// arithmetic opcode when `node` is exactly that shape (any other
/// IRBYTECODE payload stays on the generic path and rejects there).
pub(crate) fn local_compound_assign_parts(
    node: &dyn IRNode,
) -> Option<(&dyn IRNode, u8, Bytecode)> {
    let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
    if arr.inst != Bytecode::IRLIST || arr.subs.len() != 2 {
        return None;
    }
    let raw = arr.subs[1].as_any().downcast_ref::<IRNodeBytecodes>()?;
    let (idx, op) = crate::lang::compound::local_compound_parts(&raw.codes)?;
    Some((&*arr.subs[0], idx, op))
}

/// C3-R6/S2: the struct field WRITE statement `q.x = v` — the §8.10
/// reference-form lowering is a statement ARRAY with leaf subs
/// (`recv; idx; *v*; ITEMSET; POP`, lang/syntax/expr.rs), unlike the plain
/// container write's `IRNodeTriple`. The rv64 backend consumes it natively
/// with exactly the ITEMSET statement semantics (one evaluation of each
/// subtree, receiver must be a plain GET of a list slot — the ref struct's
/// arena base). Returns (receiver, index, value) when `node` is exactly
/// that shape; every other IRLIST payload keeps the generic statement walk.
pub(crate) fn field_write_stmt_parts(
    node: &dyn IRNode,
) -> Option<(&dyn IRNode, &dyn IRNode, &dyn IRNode)> {
    let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
    if arr.inst != Bytecode::IRLIST || arr.subs.len() != 5 {
        return None;
    }
    let set = arr.subs[3].as_any().downcast_ref::<IRNodeLeaf>()?;
    // push_inst leaves carry hrtv=true (ITEMSET yields the receiver); the
    // trailing POP is the explicit noret discard.
    if set.inst != Bytecode::ITEMSET || !set.hrtv {
        return None;
    }
    let tail = arr.subs[4].as_any().downcast_ref::<IRNodeLeaf>()?;
    if tail.inst != Bytecode::POP || tail.hrtv {
        return None;
    }
    Some((&*arr.subs[0], &*arr.subs[1], &*arr.subs[2]))
}

/// C3-R6/S2: the struct field COMPOUND assignment `q.x op= v` — the §8.10
/// D-S16 lowering is a 9-sub statement array of individual leaves
/// (`*v*; recv; idx; DUPN 2; ITEMGET; ROLL 3; op; ITEMSET; POP`,
/// lang/syntax/expr.rs), NOT the plain container's 5-sub
/// `IRNodeBytecodes` fragment (`compound_assign_parts`). The rv64 backend
/// consumes it with the same native read-modify-write semantics (RHS-first:
/// value, index, then the element). Returns (value, receiver, index, op)
/// when `node` is exactly that shape.
pub(crate) fn field_compound_stmt_parts(
    node: &dyn IRNode,
) -> Option<(&dyn IRNode, &dyn IRNode, &dyn IRNode, Bytecode)> {
    let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
    if arr.inst != Bytecode::IRLIST || arr.subs.len() != 9 {
        return None;
    }
    // subs[3]/subs[5]: the DUPN 2 / ROLL 3 shuffle leaves
    let dupn = arr.subs[3].as_any().downcast_ref::<IRNodeParam1>()?;
    if dupn.inst != Bytecode::DUPN || dupn.para != 2 || !dupn.hrtv {
        return None;
    }
    let get = arr.subs[4].as_any().downcast_ref::<IRNodeLeaf>()?;
    if get.inst != Bytecode::ITEMGET || !get.hrtv {
        return None;
    }
    let roll = arr.subs[5].as_any().downcast_ref::<IRNodeParam1>()?;
    if roll.inst != Bytecode::ROLL || roll.para != 3 || !roll.hrtv {
        return None;
    }
    // subs[6]: the arithmetic leaf (ADD/SUB/MUL/DIV)
    let aop = arr.subs[6]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst)
        .filter(|inst| {
            matches!(
                inst,
                Bytecode::ADD | Bytecode::SUB | Bytecode::MUL | Bytecode::DIV
            )
        })?;
    let set = arr.subs[7].as_any().downcast_ref::<IRNodeLeaf>()?;
    if set.inst != Bytecode::ITEMSET || !set.hrtv {
        return None;
    }
    let tail = arr.subs[8].as_any().downcast_ref::<IRNodeLeaf>()?;
    if tail.inst != Bytecode::POP || tail.hrtv {
        return None;
    }
    Some((&*arr.subs[0], &*arr.subs[1], &*arr.subs[2], aop))
}

/// C3-B2 R4: the value-form field write `p.x = v` — the §8.10 statement
/// array `[GET p; PU8 off; v; BUFSET; PUT p]` (expr.rs assign_field's
/// fixed-leaf patch; the receiver slot holds the struct's bytes wire per
/// D11-a). Returns (receiver, ost, src, put_slot). The value-form analogue
/// of [`field_write_stmt_parts`] (whose ITEMSET+POP tail serves the
/// ref-form list slot); here the BUFSET leaf patches the bytes slot and
/// the PUT tail stores the patched buffer back.
pub(crate) fn value_field_write_stmt_parts(
    node: &dyn IRNode,
) -> Option<(&dyn IRNode, &dyn IRNode, &dyn IRNode, u8)> {
    let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
    if arr.inst != Bytecode::IRLIST || arr.subs.len() != 5 {
        return None;
    }
    let set = arr.subs[3].as_any().downcast_ref::<IRNodeLeaf>()?;
    if set.inst != Bytecode::BUFSET || !set.hrtv {
        return None;
    }
    let put = arr.subs[4].as_any().downcast_ref::<IRNodeParam1Single>()?;
    if put.inst != Bytecode::PUT {
        return None;
    }
    Some((&*arr.subs[0], &*arr.subs[1], &*arr.subs[2], put.para))
}

/// C3-B2 R4: the value-form field compound `p.x op= v` — the D-S16 chain
/// `[v; GET p; PU8 off; DUPN 2; read…; ROLL 3; op; BUFSET; PUT p]` (expr.rs
/// assign_field's compound arm). The read form is width-shaped:
/// `{BYTE}` (u8) | `{PU8 len; CUT}` (bool) | `{PU8 len; CUT; cast}` (other
/// uints) — 9/10/11 subs. Returns (value, receiver, ost, put_slot, aop).
pub(crate) fn value_field_compound_stmt_parts(
    node: &dyn IRNode,
) -> Option<(&dyn IRNode, &dyn IRNode, &dyn IRNode, u8, Bytecode)> {
    let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
    if arr.inst != Bytecode::IRLIST || !(9..=11).contains(&arr.subs.len()) {
        return None;
    }
    let n = arr.subs.len();
    // shuffle leaves: DUPN 2 after the offset literal, ROLL 3 before the op
    let dupn = arr.subs[3].as_any().downcast_ref::<IRNodeParam1>()?;
    if dupn.inst != Bytecode::DUPN || dupn.para != 2 || !dupn.hrtv {
        return None;
    }
    let roll = arr.subs[n - 4].as_any().downcast_ref::<IRNodeParam1>()?;
    if roll.inst != Bytecode::ROLL || roll.para != 3 || !roll.hrtv {
        return None;
    }
    // read form: {BYTE} | {PU8 len, CUT} | {PU8 len, CUT, cast}
    let byte_form = arr.subs[4]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst == Bytecode::BYTE)
        .unwrap_or(false);
    let cut_form = arr.subs[4]
        .as_any()
        .downcast_ref::<IRNodeParam1>()
        .filter(|p| matches!(p.inst, Bytecode::PU8 | Bytecode::PU16))
        .is_some()
        && arr.subs[5]
            .as_any()
            .downcast_ref::<IRNodeLeaf>()
            .map(|l| l.inst == Bytecode::CUT)
            .unwrap_or(false);
    let read_len = match (byte_form, cut_form, n) {
        (true, false, 9) => 1usize,
        (false, true, 10) | (false, true, 11) => 2usize,
        _ => return None,
    };
    if n == 11 {
        // the third read sub is a cast leaf (CU8/CU16/CU32/CU64 family)
        let is_cast = arr.subs[6]
            .as_any()
            .downcast_ref::<IRNodeSingle>()
            .map(|s| {
                matches!(
                    s.inst,
                    Bytecode::CU8
                        | Bytecode::CU16
                        | Bytecode::CU32
                        | Bytecode::CU64
                        | Bytecode::CU128
                )
            })
            .unwrap_or(false);
        if !is_cast {
            return None;
        }
    }
    let _ = read_len;
    let aop = arr.subs[n - 3]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst)
        .filter(|inst| {
            matches!(
                inst,
                Bytecode::ADD | Bytecode::SUB | Bytecode::MUL | Bytecode::DIV
            )
        })?;
    let set = arr.subs[n - 2].as_any().downcast_ref::<IRNodeLeaf>()?;
    if set.inst != Bytecode::BUFSET || !set.hrtv {
        return None;
    }
    let put = arr.subs[n - 1]
        .as_any()
        .downcast_ref::<IRNodeParam1Single>()?;
    if put.inst != Bytecode::PUT {
        return None;
    }
    Some((&*arr.subs[0], &*arr.subs[1], &*arr.subs[2], put.para, aop))
}

/// C3-B2 S4: the value-container field patch `coll[i].x = v` — the
/// D-S10 statement array (expr.rs assign_field's ItemGet base, fixed
/// leaf): `[coll; idx; DUPN 2; ITEMGET; PU8 off; v; BUFSET; ITEMSET; POP]`
/// (9 subs). The DUPN/ITEMGET leaves are the stack machinery keeping
/// coll+idx single-evaluated; the fold stores the patched field bytes in
/// place (item_get yields fresh copies — no row alias). Returns
/// (coll, idx, value, off).
pub(crate) fn item_field_patch_stmt_parts(
    node: &dyn IRNode,
) -> Option<(&dyn IRNode, &dyn IRNode, &dyn IRNode, u64)> {
    let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
    if arr.inst != Bytecode::IRLIST || arr.subs.len() != 9 {
        return None;
    }
    let dupn = arr.subs[2].as_any().downcast_ref::<IRNodeParam1>()?;
    if dupn.inst != Bytecode::DUPN || dupn.para != 2 || !dupn.hrtv {
        return None;
    }
    let get = arr.subs[3].as_any().downcast_ref::<IRNodeLeaf>()?;
    if get.inst != Bytecode::ITEMGET || !get.hrtv {
        return None;
    }
    let off = crate::lang::ir_literal_value(&*arr.subs[4])
        .ok()
        .flatten()
        .and_then(|v| v.extract_u128().ok())
        .and_then(|v| u64::try_from(v).ok())?;
    let bufset = arr.subs[6].as_any().downcast_ref::<IRNodeLeaf>()?;
    if bufset.inst != Bytecode::BUFSET || !bufset.hrtv {
        return None;
    }
    let set = arr.subs[7].as_any().downcast_ref::<IRNodeLeaf>()?;
    if set.inst != Bytecode::ITEMSET || !set.hrtv {
        return None;
    }
    let tail = arr.subs[8].as_any().downcast_ref::<IRNodeLeaf>()?;
    if tail.inst != Bytecode::POP || tail.hrtv {
        return None;
    }
    Some((&*arr.subs[0], &*arr.subs[1], &*arr.subs[5], off))
}

/// C3-B2 S4: the value-container field compound `coll[i].x op= v` — the
/// D-S16 chain (expr.rs assign_field's ItemGet base compound):
/// `[v; coll; idx; DUPN 2; ITEMGET; PU8 off; DUPN 2; read…; ROLL 5; op;
/// BUFSET; ITEMSET; POP]` — the read form is width-shaped (`{BYTE}` u8 |
/// `{PU8 len; CUT}` bool | `{PU8 len; CUT; cast}` uints) — 13/14/15 subs.
/// Returns (value, coll, idx, off, aop).
pub(crate) fn item_field_compound_stmt_parts(
    node: &dyn IRNode,
) -> Option<(&dyn IRNode, &dyn IRNode, &dyn IRNode, u64, Bytecode)> {
    let arr = node.as_any().downcast_ref::<IRNodeArray>()?;
    if arr.inst != Bytecode::IRLIST || !(13..=15).contains(&arr.subs.len()) {
        return None;
    }
    let n = arr.subs.len();
    let dupn = arr.subs[3].as_any().downcast_ref::<IRNodeParam1>()?;
    if dupn.inst != Bytecode::DUPN || dupn.para != 2 || !dupn.hrtv {
        return None;
    }
    let get = arr.subs[4].as_any().downcast_ref::<IRNodeLeaf>()?;
    if get.inst != Bytecode::ITEMGET || !get.hrtv {
        return None;
    }
    let off = crate::lang::ir_literal_value(&*arr.subs[5])
        .ok()
        .flatten()
        .and_then(|v| v.extract_u128().ok())
        .and_then(|v| u64::try_from(v).ok())?;
    let dupn2 = arr.subs[6].as_any().downcast_ref::<IRNodeParam1>()?;
    if dupn2.inst != Bytecode::DUPN || dupn2.para != 2 || !dupn2.hrtv {
        return None;
    }
    // read form at 7..
    let byte_form = arr.subs[7]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst == Bytecode::BYTE)
        .unwrap_or(false);
    let cut_form = arr.subs[7]
        .as_any()
        .downcast_ref::<IRNodeParam1>()
        .filter(|p| matches!(p.inst, Bytecode::PU8 | Bytecode::PU16))
        .is_some()
        && arr.subs[8]
            .as_any()
            .downcast_ref::<IRNodeLeaf>()
            .map(|l| l.inst == Bytecode::CUT)
            .unwrap_or(false);
    match (byte_form, cut_form, n) {
        (true, false, 13) | (false, true, 14) | (false, true, 15) => {}
        _ => return None,
    }
    if n == 15 {
        // the third read sub is the cast leaf family
        let is_cast = arr.subs[9]
            .as_any()
            .downcast_ref::<IRNodeSingle>()
            .map(|sg| {
                matches!(
                    sg.inst,
                    Bytecode::CU8
                        | Bytecode::CU16
                        | Bytecode::CU32
                        | Bytecode::CU64
                        | Bytecode::CU128
                )
            })
            .unwrap_or(false);
        if !is_cast {
            return None;
        }
    }
    let roll = arr.subs[n - 5].as_any().downcast_ref::<IRNodeParam1>()?;
    if roll.inst != Bytecode::ROLL || roll.para != 5 || !roll.hrtv {
        return None;
    }
    let aop = arr.subs[n - 4]
        .as_any()
        .downcast_ref::<IRNodeLeaf>()
        .map(|l| l.inst)
        .filter(|inst| {
            matches!(
                inst,
                Bytecode::ADD | Bytecode::SUB | Bytecode::MUL | Bytecode::DIV
            )
        })?;
    let bufset = arr.subs[n - 3].as_any().downcast_ref::<IRNodeLeaf>()?;
    if bufset.inst != Bytecode::BUFSET || !bufset.hrtv {
        return None;
    }
    let set = arr.subs[n - 2].as_any().downcast_ref::<IRNodeLeaf>()?;
    if set.inst != Bytecode::ITEMSET || !set.hrtv {
        return None;
    }
    let tail = arr.subs[n - 1].as_any().downcast_ref::<IRNodeLeaf>()?;
    if tail.inst != Bytecode::POP || tail.hrtv {
        return None;
    }
    Some((&*arr.subs[0], &*arr.subs[1], &*arr.subs[2], off, aop))
}

/// Does this expression's VALUE classify as a list under the shape set?
/// Used by plan()'s escape check (a list value flowing into any consumer
/// outside the five admitted ops is a reject naming that consumer's
/// opcode) and by the PUT arm's alias detection.
pub(crate) fn expr_is_list_valued(node: &dyn IRNode, slot: &[SlotTy]) -> bool {
    // C3-R1: the honest retval lives on the ORIGINAL node — a decode-guard
    // wrapper declares hrtv=true over a statement-shaped inner block, so the
    // IRBLOCK/IRLIST arm below must consult the wrapper's own declaration.
    let hr = node.hasretval();
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return expr_is_list_valued(&*w.node, slot);
    }
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        let inner = &*n.node;
        return expr_is_list_valued_inner(inner, slot, hr);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        let read = &*f.read;
        return expr_is_list_valued_inner(read, slot, hr);
    }
    expr_is_list_valued_inner(node, slot, hr)
}

/// The wrapper-free body of `expr_is_list_valued` (`hr` = the ORIGINAL
/// node's retval declaration — an IRList array's own hasretval follows its
/// last sub, which lies for wrapper-declared keep-values).
fn expr_is_list_valued_inner(node: &dyn IRNode, slot: &[SlotTy], hr: bool) -> bool {
    let Ok(op) = Bytecode::try_from_u8(node.bytecode()) else {
        return false;
    };
    use Bytecode::*;
    match op {
        NEWLIST | PACKLIST | APPEND | CLEAR => true,
        // B2 task 5: ITEMSET yields the receiver itself (bytecode metadata
        // hasretval=1) — at a block drop position it is the admitted
        // mutation statement form; in a value position the escape check
        // rejects the consumer, exactly like APPEND.
        ITEMSET => true,
        // P3-PAIRPKG: remove/insert yield the receiver (bytecode metadata
        // hasretval=1) — a pair-marked node at a block drop position is
        // the admitted mutation form (the escape-check gate consults the
        // pair marks); unmarked nodes were already plan-rejected.
        REMOVE | INSERT => true,
        // T17: MERGE yields the receiver itself (the source's elements are
        // appended into it); KEYS/VALUES yield a fresh list (and fault 83
        // on a list receiver). All three are list-valued in a value
        // position.
        MERGE | KEYS | VALUES => true,
        // P2: CLONE yields a fresh container of the receiver's species —
        // list-valued on every admitted (list) receiver. The opt-in PUT
        // binding is its only admitted consumer; everything else keeps
        // the escape reject.
        CLONE => true,
        // B2 task 5: the compound item assignment's IRList shape is a
        // statement (its POP tail discards the container) — at a block drop
        // position it is the admitted mutation form, like APPEND/ITEMSET.
        IRLIST | IRBLOCK | IRBLOCKR if compound_assign_parts(node).is_some() => true,
        GET | GET0 | GET1 | GET2 | GET3 => slot_get_index(node)
            .map(|i| {
                matches!(
                    slot.get(i as usize),
                    Some(SlotTy::List) | Some(SlotTy::ListBytes)
                )
            })
            .unwrap_or(false),
        CHOOSE | IRIFR => node
            .as_any()
            .downcast_ref::<IRNodeTriple>()
            .map(|t| expr_is_list_valued(&*t.suby, slot) || expr_is_list_valued(&*t.subz, slot))
            .unwrap_or(false),
        IRLIST | IRBLOCK | IRBLOCKR => node
            .as_any()
            .downcast_ref::<IRNodeArray>()
            .filter(|_| hr)
            .and_then(|a| a.subs.last())
            .map(|s| expr_is_list_valued(&**s, slot))
            .unwrap_or(false),
        _ => false,
    }
}

/// T16: does this expression's VALUE classify as a MAP under the shape
/// set? The map analogue of `expr_is_list_valued` — a map value flowing
/// into any consumer outside the admitted map ops is a reject naming that
/// consumer's opcode (PUT binding of a plain alias/create is intercepted
/// by the PUT arm before this check).
pub(crate) fn expr_is_map_valued(node: &dyn IRNode, slot: &[SlotTy]) -> bool {
    let hr = node.hasretval(); // the wrapper's honest declaration (C3-R1)
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return expr_is_map_valued(&*w.node, slot);
    }
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return expr_is_map_valued_inner(&*n.node, slot, hr);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return expr_is_map_valued_inner(&*f.read, slot, hr);
    }
    expr_is_map_valued_inner(node, slot, hr)
}

/// The wrapper-free body of `expr_is_map_valued` (see
/// `expr_is_list_valued_inner` for the `hr` convention).
fn expr_is_map_valued_inner(node: &dyn IRNode, slot: &[SlotTy], hr: bool) -> bool {
    let Ok(op) = Bytecode::try_from_u8(node.bytecode()) else {
        return false;
    };
    use Bytecode::*;
    let receiver_is_map = |n: &dyn IRNode| {
        slot_get_index(n)
            .map(|i| is_map_slot(slot.get(i as usize).copied().unwrap_or(SlotTy::None)))
            .unwrap_or(false)
    };
    match op {
        NEWMAP | PACKMAP => true,
        // mutation ops yield the receiver map (hasretval=1); the admitted
        // consumer is the statement drop position (plan intercepts the arm)
        INSERT | REMOVE | ITEMSET => node
            .as_any()
            .downcast_ref::<IRNodeTriple>()
            .map(|t| receiver_is_map(&*t.subx))
            .or_else(|| {
                node.as_any()
                    .downcast_ref::<IRNodeDouble>()
                    .map(|d| receiver_is_map(&*d.subx))
            })
            .unwrap_or(false),
        MERGE => node
            .as_any()
            .downcast_ref::<IRNodeDouble>()
            .map(|d| receiver_is_map(&*d.subx))
            .unwrap_or(false),
        GET | GET0 | GET1 | GET2 | GET3 => slot_get_index(node)
            .map(|i| is_map_slot(slot.get(i as usize).copied().unwrap_or(SlotTy::None)))
            .unwrap_or(false),
        CHOOSE | IRIFR => node
            .as_any()
            .downcast_ref::<IRNodeTriple>()
            .map(|t| expr_is_map_valued(&*t.suby, slot) || expr_is_map_valued(&*t.subz, slot))
            .unwrap_or(false),
        IRLIST | IRBLOCK | IRBLOCKR => node
            .as_any()
            .downcast_ref::<IRNodeArray>()
            .filter(|_| hr)
            .and_then(|a| a.subs.last())
            .map(|s| expr_is_map_valued(&**s, slot))
            .unwrap_or(false),
        _ => false,
    }
}

/// T17: the plain `GET <list slot>` form — the container-value expression
/// every generic list consumer (TAKEFIRST/TAKELAST, MERGE, INSERT, REMOVE,
/// KEYS/VALUES, the list EQ/ordered faces, list casts, XOP old values and
/// the CHOOSE arms) accepts as an operand. Every other list-valued
/// expression form keeps the opcode-named compile reject (B-family: the
/// interpreter accepts more shapes than the kernel lowers).
pub(crate) fn list_slot_get(node: &dyn IRNode, slot: &[SlotTy]) -> Option<usize> {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return list_slot_get(&*w.node, slot);
    }
    // C3-R1: a wrapper over a slot GET (`q as list`, the L1-typed alias)
    // views as the GET itself.
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return list_slot_get(&*n.node, slot);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return list_slot_get(&*f.read, slot);
    }
    if !matches!(
        Bytecode::try_from_u8(node.bytecode()).ok(),
        Some(Bytecode::GET)
            | Some(Bytecode::GET0)
            | Some(Bytecode::GET1)
            | Some(Bytecode::GET2)
            | Some(Bytecode::GET3)
    ) {
        return None;
    }
    slot_get_index(node)
        .map(|i| i as usize)
        .filter(|i| matches!(slot.get(*i), Some(SlotTy::List)))
}

/// T17: the container-VALUE source forms an admitted PUT may bind. Every
/// one of them names a slot whose arena object is the value the
/// interpreter's PUT stores (the `Rc` clone):
///
///   * `var m = l`                GET of a list slot        -> Alias
///   * `var m = clone(l)`         CLONE of a list slot      -> Clone
///   * `var m = append(l, v)`     receiver-yielding mutation
///     (APPEND / CLEAR / ITEMSET / INSERT / REMOVE / MERGE)  -> Mutation
///   * `var m = choose(c, a, b)`  both arms list GETs       -> Choose
///   * `var m = keys(l)` / values(l) — always faults 83     -> Trap83
///
/// Anything else that is list-valued (`[l]`, a cast of a list, an ordered
/// compare) is not a storable container value here and keeps the
/// historical reject.
#[derive(Clone, Copy)]
pub(crate) enum ListBindSrc {
    Alias(usize),
    Clone(usize),
    /// The receiver slot of a receiver-yielding mutation (the value is the
    /// receiver's shared object, after the mutation ran).
    Mutation(usize),
    /// Two arm slots; the descriptor is selected at run time.
    Choose(usize, usize),
    /// KEYS/VALUES on a list: the interpreter faults CompoOpNotMatch(83)
    /// before producing the fresh list, so the binding never stores.
    Trap83,
}

pub(crate) fn list_bind_src(node: &dyn IRNode, slot: &[SlotTy]) -> Option<ListBindSrc> {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return list_bind_src(&*w.node, slot);
    }
    // C3-R1: a struct sideband over an admitted bind source (`q as list`
    // alias, a typed call result) views as the source itself.
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return list_bind_src(&*n.node, slot);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return list_bind_src(&*f.read, slot);
    }
    let op = Bytecode::try_from_u8(node.bytecode()).ok()?;
    use Bytecode::*;
    match op {
        CLONE => {
            let n = node.as_any().downcast_ref::<IRNodeSingle>()?;
            list_slot_get(&*n.subx, slot).map(ListBindSrc::Clone)
        }
        GET | GET0 | GET1 | GET2 | GET3 => list_slot_get(node, slot).map(ListBindSrc::Alias),
        APPEND | REMOVE | MERGE => {
            let n = node.as_any().downcast_ref::<IRNodeDouble>()?;
            list_slot_get(&*n.subx, slot).map(ListBindSrc::Mutation)
        }
        CLEAR => {
            let n = node.as_any().downcast_ref::<IRNodeSingle>()?;
            list_slot_get(&*n.subx, slot).map(ListBindSrc::Mutation)
        }
        INSERT | ITEMSET => {
            let n = node.as_any().downcast_ref::<IRNodeTriple>()?;
            list_slot_get(&*n.subx, slot).map(ListBindSrc::Mutation)
        }
        KEYS | VALUES => {
            let n = node.as_any().downcast_ref::<IRNodeSingle>()?;
            list_slot_get(&*n.subx, slot).map(|_| ListBindSrc::Trap83)
        }
        CHOOSE => {
            let n = node.as_any().downcast_ref::<IRNodeTriple>()?;
            let a = list_slot_get(&*n.suby, slot)?;
            let b = list_slot_get(&*n.subz, slot)?;
            Some(ListBindSrc::Choose(a, b))
        }
        _ => None,
    }
}

/// P3-PAIRPKG: does this expression subtree reference the given slot at
/// all (any GET, directly or as a list-op receiver)? Every reference to a
/// list flows through a GET node, so a plain GET-index descent is the
/// complete predicate. The pair recognizer refuses receiver references in
/// the index and value expressions: the interpreter evaluates them AFTER
/// the remove executed (shifted view — doc 75 E6 k6 probe; `length(l)`
/// mid-pair differs, `l[..]` reads the shifted element).
pub(crate) fn expr_touches_slot(node: &dyn IRNode, s: usize) -> bool {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return expr_touches_slot(&*w.node, s);
    }
    // C3-R1: struct wrappers hide their slot reads (a field read's GET
    // lives inside `read`) — the receiver-free pair discipline must see
    // them.
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return expr_touches_slot(&*n.node, s);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return expr_touches_slot(&*f.read, s);
    }
    if slot_get_index(node)
        .map(|i| i as usize == s)
        .unwrap_or(false)
    {
        return true;
    }
    children(node).into_iter().any(|c| expr_touches_slot(c, s))
}

/// P3-PAIRPKG: does this expression subtree contain statement-form nodes?
/// A pair's index/value subtrees must be pure expression forms: the
/// statement numbering cursor (`web_idx`, `WebWalk::walk_stmt`) counts
/// nested statement nodes, and the subsumed INSERT skips its dispatch —
/// any statement form inside would desync the numbering.
pub(crate) fn expr_has_stmt_form(node: &dyn IRNode) -> bool {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return expr_has_stmt_form(&*w.node);
    }
    // C3-R1: a struct wrapper's inner block/IRLIST IS a statement form
    // (decode guards are statement-shaped blocks) — the statement-numbering
    // cursor discipline must see it.
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return expr_has_stmt_form(&*n.node);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return expr_has_stmt_form(&*f.read);
    }
    let Ok(op) = Bytecode::try_from_u8(node.bytecode()) else {
        return false;
    };
    if matches!(
        op,
        Bytecode::IRLIST
            | Bytecode::IRBLOCK
            | Bytecode::IRBLOCKR
            | Bytecode::IRIF
            | Bytecode::IRWHILE
    ) {
        return true;
    }
    children(node).into_iter().any(expr_has_stmt_form)
}

/// The receiver slot of an admitted list op (ITEMGET/APPEND/CLEAR/LENGTH/
/// HASKEY): the receiver must be a plain GET of a List-typed slot. Every
/// other receiver form (a fresh literal, a bytes read, a computed value)
/// keeps the historical reject — the canonical subset text naming the op,
/// which the fitshc boundary (kernel.rs OP_CONSTRUCT) translates.
pub(crate) fn list_receiver_slot(node: &dyn IRNode, slot: &[SlotTy], op: Bytecode) -> Ret<usize> {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return list_receiver_slot(&*w.node, slot, op);
    }
    // C3-R1: a struct wrapper over the receiver GET views as the GET.
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return list_receiver_slot(&*n.node, slot, op);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return list_receiver_slot(&*f.read, slot, op);
    }
    match slot_get_index(node).filter(|i| matches!(slot.get(*i as usize), Some(SlotTy::List))) {
        Some(i) => Ok(i as usize),
        None => errf!("rv64 lower: opcode {op:?} is outside the translatable kernel subset"),
    }
}

/// T16: the receiver of a READ-ONLY list consumer (ITEMGET/LENGTH/HASKEY)
/// — admits both the uint-element class and the map-produced Bytes class.
pub(crate) fn list_any_receiver_slot(
    node: &dyn IRNode,
    slot: &[SlotTy],
    op: Bytecode,
) -> Ret<usize> {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return list_any_receiver_slot(&*w.node, slot, op);
    }
    // C3-R1: a struct wrapper over the receiver GET views as the GET
    // (a `q.x` field read lowers to ITEMGET over the base GET).
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return list_any_receiver_slot(&*n.node, slot, op);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return list_any_receiver_slot(&*f.read, slot, op);
    }
    match slot_get_index(node).filter(|i| {
        slot.get(*i as usize)
            .map(|t| is_list_slot(*t))
            .unwrap_or(false)
    }) {
        Some(i) => Ok(i as usize),
        None => errf!("rv64 lower: opcode {op:?} is outside the translatable kernel subset"),
    }
}

/// T16: the receiver of a MAP consumer — must be a plain GET of a map slot.
pub(crate) fn map_receiver_slot(node: &dyn IRNode, slot: &[SlotTy], op: Bytecode) -> Ret<usize> {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return map_receiver_slot(&*w.node, slot, op);
    }
    // C3-R1: struct wrapper transparency (same face as the list receivers).
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return map_receiver_slot(&*n.node, slot, op);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return map_receiver_slot(&*f.read, slot, op);
    }
    match slot_get_index(node).filter(|i| {
        slot.get(*i as usize)
            .map(|t| is_map_slot(*t))
            .unwrap_or(false)
    }) {
        Some(i) => Ok(i as usize),
        None => errf!(
            "rv64 lower: opcode {op:?} is outside the translatable kernel subset \
             (the receiver must be a map variable)"
        ),
    }
}

/// B2 task 5: the receiver slot of a BUFSET — a local BYTES slot. An Input
/// receiver (`data`) is rejected by name: the interpreter's bufset mutates
/// a fresh extract copy, which has no observable effect and no rv64 need.
pub(crate) fn bytes_receiver_slot(node: &dyn IRNode, slot: &[SlotTy], op: Bytecode) -> Ret<usize> {
    if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        return bytes_receiver_slot(&*w.node, slot, op);
    }
    // C3-R1: struct wrapper transparency (a value-form field write's BUFSET
    // receiver may arrive wrapped).
    if let Some(n) = node.as_any().downcast_ref::<IRNodeTyped>() {
        return bytes_receiver_slot(&*n.node, slot, op);
    }
    if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
        return bytes_receiver_slot(&*f.read, slot, op);
    }
    match slot_get_index(node) {
        Some(i) if matches!(slot.get(i as usize), Some(SlotTy::Bytes)) => Ok(i as usize),
        Some(i) if matches!(slot.get(i as usize), Some(SlotTy::Input)) => errf!(
            "rv64 lower: opcode {op:?} is outside the translatable kernel subset \
             (the receiver is the read-only input parameter — copy it into a local \
             first, e.g. `var t = data`, then {op:?} into that)"
        ),
        _ => errf!(
            "rv64 lower: opcode {op:?} is outside the translatable kernel subset \
             (the receiver must be a bytes variable)"
        ),
    }
}
