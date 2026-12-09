use super::*;

enum UintLiteralCombine {
    Folded(Box<dyn IRNode>),
    Keep(Box<dyn IRNode>, Box<dyn IRNode>),
}

impl Syntax {
    pub(super) fn parse_expr_bp(&mut self, min_prec: u8) -> Ret<Box<dyn IRNode>> {
        let mut left = self.parse_prefix_expr()?;
        loop {
            if self.try_parse_postfix(&mut left)? {
                continue;
            }
            let Some(op) = self.peek_binary_operator() else {
                break;
            };
            if op.level() < min_prec {
                break;
            }
            self.cursor.next()?;
            let right = self.parse_expr_bp(op.next_min_prec())?;
            left.checkretval()?;
            right.checkretval()?;
            // C2/D8 (plan §8.8): `0xff ++ p` on a struct operand is the closed
            // bytes base — compile-time rejection, explicit `p as bytes`.
            if op == OpTy::CAT {
                for side in [left.as_ref(), right.as_ref()] {
                    match self.l1_of(side) {
                        crate::ir::L1Ty::Struct(_) => {
                            return Err(self.err_here(
                                "a struct value has no `++` concat: the bytes base is closed \
                                 (plan §8.8 C2/D8) — write `(p as bytes)` on the struct side",
                            ));
                        }
                        crate::ir::L1Ty::RefStruct(_) => {
                            return Err(self.err_here(
                                "a reference-form struct has no `++` concat: the base is closed \
                                 (plan §8.8 C2/D8) — freeze first with `(q as bytes)`",
                            ));
                        }
                        _ => {}
                    }
                }
            }
            // C2/G4: cross-cluster scalar arithmetic/comparison is a
            // compile-time error at every guard level (zero bytes). `++`
            // (CAT) is its own byte-concatenation base and stays outside
            // this law; `&&`/`||` are logic, not scalar-domain operations.
            if !matches!(op, OpTy::CAT | OpTy::AND | OpTy::OR) {
                self.check_scalar_cluster_compat(op, left.as_ref(), right.as_ref())?;
            }
            match self.combine_uint_literals(op, left, right)? {
                UintLiteralCombine::Folded(node) => left = node,
                UintLiteralCombine::Keep(subx, suby) => {
                    left = Box::new(IRNodeDouble {
                        hrtv: true,
                        inst: op.bytecode(),
                        subx,
                        suby,
                    });
                }
            }
        }
        if min_prec == 0 && self.cursor.eat_partition('?') {
            left.checkretval()?;
            let before = self.slot_tys.clone();
            let yes = self.with_ternary_true_branch(true, |s| s.parse_expr_bp(0))?;
            yes.checkretval()?;
            let after_yes = self.slot_tys.clone();
            if !self.cursor.eat_keyword(KwTy::Colon) {
                return Err(self.err_here("ternary expression missing ':' after '?'"));
            }
            self.slot_tys = before;
            let no = self.parse_expr_bp(0)?;
            no.checkretval()?;
            let after_no = self.slot_tys.clone();
            self.slot_tys = self.join_slot_tys(&after_yes, &after_no);
            left = Self::build_choose_node(left, yes, no);
        }
        Ok(left)
    }

    fn build_choose_node(
        cond: Box<dyn IRNode>,
        yes: Box<dyn IRNode>,
        no: Box<dyn IRNode>,
    ) -> Box<dyn IRNode> {
        Box::new(IRNodeTriple {
            hrtv: true,
            inst: Bytecode::CHOOSE,
            subx: cond,
            suby: yes,
            subz: no,
        })
    }

    /// C2/G4: cross-cluster scalar arithmetic and comparison are compile
    /// errors at every guard level and every function kind (zero bytes —
    /// the check runs at parse time on the L1 sideband). The clusters are
    /// the §3.1 same-cluster conversion domains
    /// ([`super::call::same_cluster_scalar`]): the uint family mixes freely
    /// (runtime range checks own narrowing); every other scalar matches
    /// only itself, plus the mutually-castable `Address ↔ Bytes` pair.
    ///
    /// - Arithmetic (`+ - * / % ** << >> & ^ |`): both operands must live
    ///   in the uint cluster when both are known — a uint mixed with a
    ///   known non-uint scalar (`u64 + bool`) is the G4 cross-cluster.
    ///   Two non-uint scalars of the SAME cluster (`bytes + bytes`) are
    ///   not a G4 cross-cluster; they stay a runtime matter.
    /// - Comparison (`== != < > <= >=`): both known scalars must be
    ///   same-cluster (`u64 == bytes` is the G4 cross-cluster).
    ///
    /// `++` never reaches here (its own closed-bytes base), and
    /// `&&`/`||`/`!` are logic — any value may act as a condition.
    /// Unknown/Dynamic/Opaque sources and non-scalar L1 shapes
    /// (containers, structs) skip the check: G4 is exactly "scalar vs
    /// scalar, provably different clusters".
    fn check_scalar_cluster_compat(
        &self,
        op: OpTy,
        left: &dyn IRNode,
        right: &dyn IRNode,
    ) -> Ret<()> {
        use OpTy::*;
        let arithmetic = matches!(
            op,
            ADD | SUB | MUL | DIV | MOD | POW | BSHL | BSHR | BAND | BXOR | BOR
        );
        let comparison = matches!(op, EQ | NEQ | LT | LE | GT | GE);
        if !(arithmetic || comparison) {
            return Ok(());
        }
        let (Some(a), Some(b)) = (self.l1_of(left).scalar(), self.l1_of(right).scalar()) else {
            return Ok(());
        };
        let ok = if arithmetic {
            // A uint mixed with a known non-uint scalar is the G4 defect.
            !((a.is_uint() && !b.is_uint()) || (!a.is_uint() && b.is_uint()))
        } else {
            super::call::same_cluster_scalar(a, b)
        };
        if ok {
            return Ok(());
        }
        let hint = if arithmetic {
            "cast one side to the other's uint width or retype the value"
        } else {
            "cast one side explicitly (e.g. `as bytes` / `as u64`) or compare like with like"
        };
        Err(self.err_here(format!(
            "operator '{}' crosses scalar clusters: '{}' vs '{}' (plan G4/C2: cross-cluster \
             arithmetic and comparison are compile errors at every guard level; hint: {hint})",
            op.symbol(),
            a.name(),
            b.name(),
        )))
    }

    /// C3 (plan §C3): the constant-fold placement law for a computed
    /// literal result. `target` is the operands' joined (max) produced
    /// width.
    /// - Both operands untyped → WIDEN: the fold keeps the operand floor
    ///   (`300 - 50` stays u16) and widens only when the result outgrows
    ///   it (`255 + 1` is u16). It never narrows below the operands — a
    ///   suffix equal to the value's natural encoding emits no cast node
    ///   (G-09), so a written type can be invisible here; the floor keeps
    ///   that spelling's width face intact.
    /// - At least one operand typed → CAP: the joined operand width caps
    ///   the result — the value must fit, otherwise the literal
    ///   expression is a compile error directing to a wider type. No
    ///   silent widening past a written type (`255u8 + 1u8` refuses).
    pub(crate) fn fold_uint_literal_result(
        typed: bool,
        target: ValueTy,
        value: u128,
    ) -> Ret<Box<dyn IRNode>> {
        if typed {
            let max = Self::uint_width_max(target);
            if value > max {
                return errf!(
                    "integer literal expression result {value} does not fit '{}' (max {max}) \
                     (plan C3: a typed literal operation takes the widest operand width; \
                     write a wider type)",
                    target.name()
                );
            }
            // Same face as `emit_uint_literal`/G-09: `cast_literal_up`
            // emits ZERO instructions when the value's natural encoding
            // already sits at `target`, and the full cast when the target
            // is wider. User-written `as` lowering never passes here.
            return Ok(Self::cast_literal_up(push_num(value), target));
        }
        let mut ty = target;
        let natural = Self::uint_width_of(value);
        if Self::uint_width_rank(natural) > Self::uint_width_rank(ty) {
            ty = natural;
        }
        Ok(Self::emit_uint_literal(value, ty))
    }

    /// C3: `a ** b` over the unbounded uint domain. `None` means the result
    /// leaves u128 — either by value or because the exponent leaves u32
    /// with a base ≥ 2 (then it certainly leaves u128). Trivial bases 0/1
    /// and the `** 0 == 1` identity stay exact; `0 ** 0 == 1` matches the
    /// runtime `checked_pow(0)` face.
    fn literal_pow(a: u128, b: u128) -> Option<u128> {
        if b == 0 {
            return Some(1);
        }
        if a <= 1 {
            return Some(a);
        }
        let e = u32::try_from(b).ok()?;
        a.checked_pow(e)
    }

    /// C3/C8: the shared fold MATH for two uint operand values — the exact
    /// law `combine_uint_literals` runs over bare literal pairs, and the
    /// SAME evaluator a constant definition site runs for its constant
    /// expression (plan C8 task 3: "integer arithmetic shares the
    /// combine_uint_literals fold"). Shifts fold in unbounded uint arithmetic;
    /// the zero divisor
    /// and the negative subtract are compile errors (dead branches too);
    /// results leaving u128 keep the exceeds-u128 error.
    pub(crate) fn fold_uint_pair_value(op: OpTy, a: u128, b: u128) -> Ret<u128> {
        if matches!(op, OpTy::BSHL | OpTy::BSHR) {
            // C3: the untyped face auto-widens by the result, the typed face
            // checks the fit at the joined width. The old same-width
            // `checked_shl` fold made `1 << 10` (and every untyped shift with
            // amount ≥ the operands' natural width) a guaranteed runtime
            // fault; it now folds to 1024. A left shift whose mathematical
            // result leaves u128 keeps the existing exceeds-u128 error; a
            // right shift past any width is 0.
            let shifted = if op == OpTy::BSHL {
                if b >= 128 {
                    (a == 0).then_some(0)
                } else {
                    // `2^b` times `a`: `checked_mul` catches the result
                    // leaving u128 (Rust's `checked_shl` would silently
                    // discard the shifted-out high bits instead).
                    a.checked_mul(1u128 << b)
                }
            } else {
                Some(if b >= 128 { 0 } else { a >> b })
            };
            let Some(value) = shifted else {
                return errf!("integer literal expression exceeds u128");
            };
            return Ok(value);
        }
        let folded = match op {
            OpTy::ADD => a.checked_add(b),
            OpTy::SUB => a.checked_sub(b),
            OpTy::MUL => a.checked_mul(b),
            OpTy::DIV | OpTy::MOD if b == 0 => {
                // C3: a constant zero divisor is a compile error — even in
                // a branch that may never execute (the old rule left it to
                // a runtime Arithmetic fault).
                return errf!(
                    "integer literal expression divides by zero: {a} {} 0 \
                     (plan C3: constant division by zero is a compile error, \
                     even in code that may not execute)",
                    op.symbol()
                );
            }
            OpTy::DIV => Some(a / b),
            OpTy::MOD => Some(a % b),
            OpTy::POW => Self::literal_pow(a, b),
            OpTy::BAND => Some(a & b),
            OpTy::BXOR => Some(a ^ b),
            OpTy::BOR => Some(a | b),
            _ => None,
        };
        // Only ADD/SUB/MUL/POW can reach `None` here: the zero divisor
        // is rejected above and the bitwise ops are total.
        match folded {
            Some(value) => Ok(value),
            None if op == OpTy::SUB => errf!(
                "integer literal expression underflows: {a} - {b} is negative \
                 (plan C3: constant underflow is a compile error, even in \
                 code that may not execute)"
            ),
            None => errf!("integer literal expression exceeds u128"),
        }
    }

    /// C8: is this node a named-constant reference marker (through any paren
    /// `IRNodeWrapOne` layers — `(X) + 1` still carries the marker)?
    /// Detection does NOT go through [`Self::literal_inner`]: the width
    /// machinery must see through the marker, while this check must see the
    /// marker itself.
    fn is_const_ref_node(node: &dyn IRNode) -> bool {
        let mut node = node;
        while let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
            node = w.node.as_ref();
        }
        node.as_any().downcast_ref::<IRNodeConstRef>().is_some()
    }

    fn combine_uint_literals(
        &mut self,
        op: OpTy,
        left: Box<dyn IRNode>,
        right: Box<dyn IRNode>,
    ) -> Ret<UintLiteralCombine> {
        // C8 (plan §C8 task 1): a named-constant reference is a read-only
        // variable face — folding happens between bare literals only, so any
        // pair carrying a constant reference keeps BOTH operands raw (the
        // reference's own push+cast chain and the other side untouched). Two
        // carve-outs, both pre-C8 faces that survive:
        // - comparisons still get their width-alignment casts (plan C8:
        //   "width-alignment casts inside comparisons are kept") — they align
        //   the runtime
        //   op's operand widths exactly as the bare-literal face does;
        // - the provable-failure diagnostic runs below (warning only — the
        //   operation is still emitted and will fault at runtime).
        if Self::is_const_ref_node(left.as_ref()) || Self::is_const_ref_node(right.as_ref()) {
            if matches!(
                op,
                OpTy::EQ | OpTy::NEQ | OpTy::LT | OpTy::LE | OpTy::GT | OpTy::GE
            ) {
                let (subx, suby) = Self::align_uint_literal_widths(left, right);
                return Ok(UintLiteralCombine::Keep(subx, suby));
            }
            if !matches!(op, OpTy::CAT) {
                self.warn_const_op_provable_failure(op, left.as_ref(), right.as_ref());
            }
            return Ok(UintLiteralCombine::Keep(left, right));
        }
        if !Self::is_uint_literal_node(left.as_ref()) || !Self::is_uint_literal_node(right.as_ref())
        {
            return Ok(UintLiteralCombine::Keep(left, right));
        }
        let (Some(left_value), Some(right_value)) = (
            crate::lang::ir_literal_value(Self::literal_inner(left.as_ref()))?,
            crate::lang::ir_literal_value(Self::literal_inner(right.as_ref()))?,
        ) else {
            return Ok(UintLiteralCombine::Keep(left, right));
        };
        let (Ok(a), Ok(b)) = (left_value.extract_u128(), right_value.extract_u128()) else {
            return Ok(UintLiteralCombine::Keep(left, right));
        };
        // C3: a written type — a suffix (`100u64`) or the equivalent
        // literal-face `as` cast — pins its operand and CAPS the fold at
        // the joined operand width. Untyped operands take the WIDEN law:
        // the fold keeps the joined operand width as a floor and widens
        // only when the result outgrows it. A suffix that equals the
        // natural encoding (`100000u32` → CU32(PBUF)) emits no cast node,
        // so it reads untyped here — inherited G-09 quirk; the floor
        // makes that spelling behave exactly like the typed fit case.
        let typed = Self::literal_suffix_floor(left.as_ref()).is_some()
            || Self::literal_suffix_floor(right.as_ref()).is_some();
        let target = {
            let lt = Self::literal_produced_width(left.as_ref());
            let rt = Self::literal_produced_width(right.as_ref());
            if Self::uint_width_rank(rt) > Self::uint_width_rank(lt) {
                rt
            } else {
                lt
            }
        };
        // C3/C8 shared fold math — the SAME evaluator the constant
        // definition sites run (`lang/const_expr.rs`), so definition-site
        // constant expressions and body literal pairs can never disagree.
        // Only the folding ops enter it: comparisons and `++` keep their
        // runtime-op faces below.
        if matches!(
            op,
            OpTy::ADD
                | OpTy::SUB
                | OpTy::MUL
                | OpTy::DIV
                | OpTy::MOD
                | OpTy::POW
                | OpTy::BAND
                | OpTy::BXOR
                | OpTy::BOR
                | OpTy::BSHL
                | OpTy::BSHR
        ) {
            // DEF-h1-1: the C3 fold face answers at the expression cursor —
            // same placement law the parse errors use.
            let value =
                Self::fold_uint_pair_value(op, a, b).map_err(|e| self.err_here(e.to_string()))?;
            return Ok(UintLiteralCombine::Folded(
                Self::fold_uint_literal_result(typed, target, value)
                    .map_err(|e| self.err_here(e.to_string()))?,
            ));
        }
        if matches!(op, OpTy::CAT) {
            return Ok(UintLiteralCombine::Keep(left, right));
        }
        // Comparisons stay a runtime op over width-aligned literal faces
        // (plan C8: the compare width-alignment casts survive the fold law).
        let (subx, suby) = Self::align_uint_literal_widths(left, right);
        Ok(UintLiteralCombine::Keep(subx, suby))
    }

    /// C8 (plan §C8 task 2): the provable-failure diagnostic for a
    /// constant-vs-constant / constant-vs-literal arithmetic, shift or
    /// bitwise operation at a use site. The pair is NOT folded (the
    /// reference keeps its read-only-variable emission), but when both
    /// operands carry compile-time values the runtime op can be SIMULATED
    /// exactly: join the runtime widths (`arithmetic_args2` face) and run
    /// the interpreter's checked math. A provable fault — `u64::MAX + 1`,
    /// a division by zero, a negative subtract, a shift past the width —
    /// becomes a WARNING (never an error: the pair is emitted and the
    /// fault surfaces at runtime, exactly like any variable arithmetic).
    fn warn_const_op_provable_failure(&mut self, op: OpTy, left: &dyn IRNode, right: &dyn IRNode) {
        let (Ok(Some(lval)), Ok(Some(rval))) = (
            crate::lang::ir_literal_value(Self::literal_inner(left)),
            crate::lang::ir_literal_value(Self::literal_inner(right)),
        ) else {
            return;
        };
        let Some(desc) = const_op_runtime_fault(op, &lval, &rval) else {
            return;
        };
        self.emit.warnings.push(format!(
            "constant expression provably fails at runtime: {desc} \
             (plan C8: named-constant operands are read-only variables at use sites — \
             the operation is emitted unfolded and will fault; \
             compute it over bare literals or widen the constants)"
        ));
    }

    fn align_uint_literal_widths(
        left: Box<dyn IRNode>,
        right: Box<dyn IRNode>,
    ) -> (Box<dyn IRNode>, Box<dyn IRNode>) {
        let mut ty = Self::literal_produced_width(left.as_ref());
        let right_ty = Self::literal_produced_width(right.as_ref());
        if Self::uint_width_rank(right_ty) > Self::uint_width_rank(ty) {
            ty = right_ty;
        }
        (
            Self::cast_literal_up(left, ty),
            Self::cast_literal_up(right, ty),
        )
    }

    pub(crate) fn emit_uint_literal(value: u128, ty: ValueTy) -> Box<dyn IRNode> {
        Self::cast_literal_up(push_num(value), ty)
    }

    fn is_uint_literal_node(node: &dyn IRNode) -> bool {
        use Bytecode::*;
        let node = Self::literal_inner(node);
        if let Some(leaf) = node.as_any().downcast_ref::<IRNodeLeaf>() {
            return matches!(leaf.inst, P0 | P1 | P2 | P3);
        }
        if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1>() {
            return p.inst == PU8;
        }
        if let Some(p) = node.as_any().downcast_ref::<IRNodeParam2>() {
            return p.inst == PU16;
        }
        if let Some(single) = node.as_any().downcast_ref::<IRNodeSingle>() {
            return matches!(single.inst, CU8 | CU16 | CU32 | CU64 | CU128);
        }
        false
    }

    pub(crate) fn uint_width_of(n: u128) -> ValueTy {
        if n <= u8::MAX as u128 {
            ValueTy::U8
        } else if n <= u16::MAX as u128 {
            ValueTy::U16
        } else if n <= u32::MAX as u128 {
            ValueTy::U32
        } else if n <= u64::MAX as u128 {
            ValueTy::U64
        } else {
            ValueTy::U128
        }
    }

    /// C3: inclusive upper bound of a uint width — the fit check for the
    /// typed literal-fold placement.
    pub(crate) fn uint_width_max(ty: ValueTy) -> u128 {
        match ty {
            ValueTy::U8 => u8::MAX as u128,
            ValueTy::U16 => u16::MAX as u128,
            ValueTy::U32 => u32::MAX as u128,
            ValueTy::U64 => u64::MAX as u128,
            _ => u128::MAX,
        }
    }

    pub(crate) fn uint_width_rank(ty: ValueTy) -> u8 {
        match ty {
            ValueTy::U8 => 1,
            ValueTy::U16 => 2,
            ValueTy::U32 => 3,
            ValueTy::U64 => 4,
            ValueTy::U128 => 5,
            _ => 0,
        }
    }

    /// `100u64` is a cast wrapped around the number's own encoding.
    /// A bare `70000` is itself a `CU32` of raw bytes, and is not a suffix.
    pub(crate) fn literal_suffix_floor(node: &dyn IRNode) -> Option<ValueTy> {
        use Bytecode::*;
        let node = Self::literal_inner(node);
        let single = node.as_any().downcast_ref::<IRNodeSingle>()?;
        let ty = match single.inst {
            CU8 => ValueTy::U8,
            CU16 => ValueTy::U16,
            CU32 => ValueTy::U32,
            CU64 => ValueTy::U64,
            CU128 => ValueTy::U128,
            _ => return None,
        };
        let child = single.subx.as_ref();
        let natural_wide = child
            .as_any()
            .downcast_ref::<IRNodeParams>()
            .is_some_and(|params| params.inst == PBUF);
        if natural_wide { None } else { Some(ty) }
    }

    pub(crate) fn literal_produced_width(node: &dyn IRNode) -> ValueTy {
        use Bytecode::*;
        let node = Self::literal_inner(node);
        if let Some(floor) = Self::literal_suffix_floor(node) {
            return floor;
        }
        if let Some(leaf) = node.as_any().downcast_ref::<IRNodeLeaf>()
            && matches!(leaf.inst, P0 | P1 | P2 | P3)
        {
            return ValueTy::U8;
        }
        if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1>()
            && p.inst == PU8
        {
            return ValueTy::U8;
        }
        if let Some(p) = node.as_any().downcast_ref::<IRNodeParam2>()
            && p.inst == PU16
        {
            return ValueTy::U16;
        }
        if let Some(single) = node.as_any().downcast_ref::<IRNodeSingle>() {
            return match single.inst {
                CU32 => ValueTy::U32,
                CU64 => ValueTy::U64,
                CU128 => ValueTy::U128,
                _ => ValueTy::U8,
            };
        }
        ValueTy::U8
    }

    pub(crate) fn cast_literal_up(node: Box<dyn IRNode>, ty: ValueTy) -> Box<dyn IRNode> {
        if Self::uint_width_rank(Self::literal_produced_width(node.as_ref()))
            >= Self::uint_width_rank(ty)
        {
            node
        } else {
            Self::build_cast_node(node, ty)
        }
    }

    /// The literal face of a node: through paren wraps AND through the C8
    /// named-constant-reference marker — the width/suffix/value machinery
    /// (`literal_produced_width`, `literal_suffix_floor`,
    /// `ir_literal_value` callers) sees the const's own push+cast chain.
    /// Fold-participant detection is the SEPARATE `is_const_ref_node`
    /// (it must see the marker, not through it).
    fn literal_inner(mut node: &dyn IRNode) -> &dyn IRNode {
        loop {
            if let Some(wrap) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
                node = wrap.node.as_ref();
            } else if let Some(cr) = node.as_any().downcast_ref::<IRNodeConstRef>() {
                node = cr.node.as_ref();
            } else {
                break;
            }
        }
        node
    }

    /// Cast instruction the `as <ty>` arm would build for `target_ty`
    /// (None for types without a literal cast instruction).
    fn target_cast_inst(target_ty: ValueTy) -> Option<Bytecode> {
        use Bytecode::*;
        Some(match target_ty {
            ValueTy::U8 => CU8,
            ValueTy::U16 => CU16,
            ValueTy::U32 => CU32,
            ValueTy::U64 => CU64,
            ValueTy::U128 => CU128,
            ValueTy::Bytes => CBYTES,
            _ => return None,
        })
    }

    /// Cast instruction of a literal-shaped node (behind any parens), if it is one.
    fn literal_cast_inst(node: &dyn IRNode) -> Option<Bytecode> {
        use Bytecode::*;
        let inner = Self::literal_inner(node);
        inner
            .as_any()
            .downcast_ref::<IRNodeSingle>()
            .and_then(|single| match single.inst {
                CU8 | CU16 | CU32 | CU64 | CU128 | CBYTES => Some(single.inst),
                _ => None,
            })
    }

    fn parse_prefix_expr(&mut self) -> Ret<Box<dyn IRNode>> {
        let token = self.cursor.next()?;
        match token {
            Token::Identifier(id) => self.parse_identifier_expr(id),
            // §7.3.1: a raw identifier is the identifier at every
            // expression/name position — same text, same resolution.
            Token::RawIdentifier(id) => self.parse_identifier_expr(id),
            Token::Keyword(KwTy::This) => self.parse_identifier_expr("this".to_string()),
            Token::Keyword(KwTy::Self_) => self.parse_identifier_expr("self".to_string()),
            Token::Keyword(KwTy::Upper) => self.parse_identifier_expr("upper".to_string()),
            Token::Keyword(KwTy::Super) => self.parse_identifier_expr("super".to_string()),
            Token::Keyword(KwTy::Tuple) => self.parse_tuple_literal(),
            Token::Integer(n) => Ok(push_num(n)),
            Token::IntegerWithSuffix(n, kw) => self.parse_integer_with_suffix_literal(n, kw),
            Token::Character(b) => Ok(push_num(b as u128)),
            Token::Address(addr) => Ok(push_addr(addr)),
            Token::Bytes(bytes) => push_bytes(&bytes),
            Token::Partition('(') => self.parse_group_expr(),
            Token::Partition('[') => self.parse_list_literal(),
            Token::Partition('{') => {
                self.cursor.rewind_one();
                Ok(Box::new(self.parse_group_block(self.mode.expect_retval)?))
            }
            Token::Operator(OpTy::NOT) | Token::Keyword(KwTy::Not) => {
                let expr = self.parse_expr_bp(OpTy::NOT.next_min_prec())?;
                expr.checkretval()?;
                Ok(push_single(Bytecode::NOT, expr))
            }
            Token::Keyword(KwTy::If) => self.parse_if_expr(),
            Token::Keyword(KwTy::While) => self.parse_while_expr(),
            Token::Keyword(KwTy::Ext) => {
                self.parse_ext_receiver_call("ext(index) call format invalid")
            }
            Token::Keyword(KwTy::Call) => self.parse_generic_call_expr(),
            Token::Keyword(KwTy::CodeCall) => self.parse_codecall_expr(),
            Token::Keyword(KwTy::CallExt) => self.parse_short_lib_call_invoke(
                Bytecode::CALLEXT,
                "callext body",
                "callext target format invalid",
                CallSpec::callext,
            ),
            Token::Keyword(KwTy::CallExtView) => self.parse_short_lib_call_invoke(
                Bytecode::CALLEXTVIEW,
                "callextview body",
                "callextview target format invalid",
                CallSpec::callextview,
            ),
            Token::Keyword(KwTy::CallUseView) => self.parse_short_lib_call_invoke(
                Bytecode::CALLUSEVIEW,
                "calluseview body",
                "calluseview target format invalid",
                CallSpec::calluseview,
            ),
            Token::Keyword(KwTy::CallUsePure) => self.parse_short_lib_call_invoke(
                Bytecode::CALLUSEPURE,
                "callusepure body",
                "callusepure target format invalid",
                CallSpec::callusepure,
            ),
            Token::Keyword(KwTy::CallThis) => self.parse_short_local_call_invoke(
                Bytecode::CALLTHIS,
                "callthis body",
                "callthis target format invalid",
                CallSpec::callthis,
            ),
            Token::Keyword(KwTy::CallSelf) => self.parse_short_local_call_invoke(
                Bytecode::CALLSELF,
                "callself body",
                "callself target format invalid",
                CallSpec::callself,
            ),
            Token::Keyword(KwTy::CallSuper) => self.parse_short_local_call_invoke(
                Bytecode::CALLSUPER,
                "callsuper body",
                "callsuper target format invalid",
                CallSpec::callsuper,
            ),
            Token::Keyword(KwTy::CallSelfView) => self.parse_short_local_call_invoke(
                Bytecode::CALLSELFVIEW,
                "callselfview body",
                "callselfview target format invalid",
                CallSpec::callselfview,
            ),
            Token::Keyword(KwTy::CallSelfPure) => self.parse_short_local_call_invoke(
                Bytecode::CALLSELFPURE,
                "callselfpure body",
                "callselfpure target format invalid",
                CallSpec::callselfpure,
            ),
            Token::Keyword(KwTy::List) => self.parse_keyword_list_literal(),
            Token::Keyword(KwTy::Map) => self.parse_map_literal(),
            Token::Keyword(KwTy::Nil) => Ok(push_nil()),
            Token::Keyword(KwTy::True) => Ok(push_inst(Bytecode::PTRUE)),
            Token::Keyword(KwTy::False) => Ok(push_inst(Bytecode::PFALSE)),
            Token::Operator(op) => Err(self.err_here(format!(
                "operator '{}' cannot start expression",
                op.symbol()
            ))),
            other => {
                // §7.3 K8: the §7.3-upgraded keywords at an expression /
                // Reference-form struct construction `ref Name { .. }` (plan
                // §8.2/R1/C4): `ref` is exclusive to structs (CN22 rejects
                // `ref list`/`ref map`/`ref tuple`).
                if matches!(&other, Token::Keyword(KwTy::Ref)) {
                    match self.cursor.peek() {
                        Some(Token::Keyword(KwTy::List | KwTy::Map | KwTy::Tuple)) => {
                            let kw = self.cursor.next()?;
                            return Err(self.err_here(format!(
                                "`ref` is exclusive to struct types: {} is already a container \
                                 type (plan §8.8 C4)",
                                crate::lang::token_desc(&kw)
                            )));
                        }
                        Some(Token::Identifier(_) | Token::RawIdentifier(_))
                            if !self.in_cond_block_ctx()
                                && matches!(
                                    self.cursor.peek_at(1),
                                    Some(Token::Partition('{'))
                                ) =>
                        {
                            let name_tok = self.cursor.next()?;
                            let name = name_tok.ident_text().unwrap().to_string();
                            return self.parse_ref_struct_literal(name);
                        }
                        _ => {}
                    }
                }
                // name position answer the migration hint with the backtick
                // escape. Every other token keeps the generic error (the
                // `include` pins assert on it).
                if let Token::Keyword(kw) = &other
                    && matches!(
                        kw,
                        KwTy::Ref
                            | KwTy::Inline
                            | KwTy::Define
                            | KwTy::Macro
                            | KwTy::Debug
                            | KwTy::Release
                            | KwTy::Rv64im
                            | KwTy::Account
                    )
                {
                    let name = crate::lang::kw_source_spelling(*kw);
                    return Err(self.err_here(format!(
                        "reserved keyword '{name}' cannot be used here unescaped — '{name}' \
                         is a reserved keyword (plan §7.3); write the name as `{name}` \
                         (backtick raw identifier) or rename it"
                    )));
                }
                Err(self.err_here(format!(
                    "unsupported token {}",
                    crate::lang::token_desc(&other)
                )))
            }
        }
    }

    fn parse_identifier_expr(&mut self, id: String) -> Ret<Box<dyn IRNode>> {
        if start_with_char(&id, '$') {
            let stripped = id.trim_start_matches('$');
            if stripped == "param" {
                return self.parse_param_stmt();
            }
        }
        match self.cursor.peek() {
            Some(Token::Partition('(')) => self.parse_free_call(id),
            // P-literal / C3 (plan §8.8): `Name { .. }` at a value position is
            // the ONE composite-construction head. A declared struct name
            // constructs the value form; an undeclared name is a compile
            // error — it NEVER falls back to a map literal (a typo'd
            // constructor must not silently produce a runtime-keyed map).
            // Inside an `if`/`while` condition the `{` keeps its block
            // reading (`if x {` — the parser-side twin of the debug_flavor
            // ExprCtx arbitration).
            Some(Token::Partition('{')) if !self.in_cond_block_ctx() => {
                match self.struct_schema(&id) {
                    // The construction consumes the `{` itself.
                    Some(schema) => self.parse_struct_construction(schema),
                    None => Err(self.err_here(format!(
                        "'{id}' is not a declared struct — a '{{'-braced literal after an \
                         undeclared name is a compile error and never falls back to a map \
                         literal (plan §8.8 C3); declare the struct, fix the spelling, or \
                         write map {{ .. }} for a runtime-keyed map"
                    ))),
                }
            }
            Some(Token::Keyword(sep @ (KwTy::Dot | KwTy::Colon | KwTy::DColon))) => {
                if *sep == KwTy::Colon && self.mode.ternary_true_branch {
                    return self.link_symbol(&id);
                }
                // §8.6 (pre-M2): `name.field` without call parentheses is a
                // field-access suffix, not a selector call. Selector
                // receivers (`self` / `this` / `upper` / `super`) keep the
                // call dispatch unconditionally — their bare-keyword selector
                // exemption (§9.13①) is untouched — and a plain identifier
                // keeps it only in the `name.selector(..)` shape.
                if *sep == KwTy::Dot
                    && !matches!(id.as_str(), "self" | "this" | "upper" | "super")
                    && !Self::dot_selector_call_form(&self.cursor)
                {
                    self.cursor.next()?;
                    let left = self.link_symbol(&id)?;
                    return self.parse_field_suffix(left);
                }
                let sep = *sep;
                self.cursor.next()?;
                self.parse_identifier_receiver_call(id, sep)
            }
            _ => self.link_symbol(&id),
        }
    }

    /// True at a cursor positioned on `.` when the upcoming shape is the
    /// receiver-call `name.selector(..)` — the token after the dot is one of
    /// the selector spellings [`Syntax::parse_call_selector_token`] consumes
    /// (identifier / raw identifier / bare-keyword pass-through / 4-byte or
    /// integer raw selector) and the call parentheses follow. Any other shape
    /// after the dot is the §8.6 field-access suffix.
    fn dot_selector_call_form(cursor: &Cursor) -> bool {
        if !matches!(cursor.peek(), Some(Token::Keyword(KwTy::Dot))) {
            return false;
        }
        match cursor.peek_at(1) {
            Some(
                Token::Identifier(_)
                | Token::RawIdentifier(_)
                | Token::Keyword(_)
                | Token::Bytes(_)
                | Token::Integer(_),
            ) => {}
            _ => return false,
        }
        matches!(cursor.peek_at(2), Some(Token::Partition('(')))
    }

    /// `base.field` — the postfix field-access suffix (plan §8.6: `r.a.x`,
    /// `l[0].x`, `(e).x`, `f(k).x` chains). The generic pre-M2 layer lowers
    /// a field read to the same `ITEMGET` node `base["field"]` builds (the
    /// P-key runtime side); the M2 struct milestone replaces the lowering for
    /// struct receivers with the schema index. The field name must be an
    /// identifier (raw identifiers take their text); a bare keyword answers
    /// with the §7.3.1 backtick hint.
    fn parse_field_suffix(&mut self, left: Box<dyn IRNode>) -> Ret<Box<dyn IRNode>> {
        let name = self.expect_ident_name("field name")?;
        left.checkretval()?;
        self.field_access_link(left, name)
    }

    /// One `.name` link. A struct-typed receiver (plan §8.10) resolves the
    /// schema path: fixed leaves read at the flattened constant offset
    /// (D-S17), nested hops flatten onto the same base, varlen `bytes`
    /// fields walk the prefix chain. Every other receiver keeps the generic
    /// pre-M2 lowering (`.field` ≡ `["field"]` — map receivers are the real
    /// semantics; F's characterization twins stay byte-identical there).
    fn field_access_link(&mut self, left: Box<dyn IRNode>, name: String) -> Ret<Box<dyn IRNode>> {
        match self.l1_of(left.as_ref()) {
            crate::ir::L1Ty::Struct(schema) => self.struct_field_read(left, schema, name),
            crate::ir::L1Ty::RefStruct(schema) => self.ref_struct_field_read(left, schema, name),
            _ => {
                let field = push_bytes(name.as_bytes())?;
                Ok(Box::new(IRNodeDouble {
                    hrtv: true,
                    inst: Bytecode::ITEMGET,
                    subx: left,
                    suby: field,
                }))
            }
        }
    }

    /// L1 inferred type of an already-parsed expression node (plan §2.1):
    /// typed wrappers win, then slot GETs (the sideband), then the scalar
    /// cast/literal width machinery.
    ///
    /// CHANGES C2 scheme 1 (2026-12-04, modeling-debt convergence): every opcode-carrier
    /// shape classifies **exhaustively** — its own modeled rules first, then a
    /// delegation to `unmodeled_opcode_l1` (a wildcard-free `Bytecode` match
    /// that consults the `IrFn` L1 table and answers `Opaque` for everything
    /// else). Nothing falls through to a silent `Unknown` any more: a new
    /// opcode or `IrFn` variant fails this build until classified, and an
    /// unmodeled shape is `L1Ty::Opaque` (Dynamic treatment). `Unknown` is
    /// reserved for modeled-rule violations (e.g. `Point + 1`, cross-cluster
    /// arithmetic) and keeps the hard compile error.
    pub(super) fn l1_of(&self, node: &dyn IRNode) -> crate::ir::L1Ty {
        use Bytecode::*;
        if let Some(t) = node.as_any().downcast_ref::<IRNodeTyped>() {
            return t.l1.clone();
        }
        if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
            return self.l1_of(w.node.as_ref());
        }
        // C8: a named-constant reference is transparent for the L1 sideband —
        // the const's chain carries its own scalar face (the declared/produced
        // width), so G4 cluster checks and framed-call argument checks see
        // exactly what they saw pre-C8 (the inlined literal face).
        if let Some(cr) = node.as_any().downcast_ref::<IRNodeConstRef>() {
            return self.l1_of(cr.node.as_ref());
        }
        if let Some(f) = node.as_any().downcast_ref::<IRNodeFieldRead>() {
            return f.l1.clone();
        }
        if let Some(sb) = node.as_any().downcast_ref::<crate::ir::IRNodeSpliceBody>()
            && let Some(last) = sb.subs.last()
        {
            return self.l1_of(last.as_ref());
        }
        if let Some(arr) = node.as_any().downcast_ref::<IRNodeArray>() {
            if arr.subs.len() == 1 {
                return self.l1_of(arr.subs[0].as_ref());
            }
            if arr.inst == IRBLOCKR
                && let Some(last) = arr.subs.last()
            {
                return self.l1_of(last.as_ref());
            }
            // Multi-sub statement arrays / IRBLOCK carry no value type
            // (table-unmodeled shape -> Opaque).
            return crate::ir::L1Ty::Opaque;
        }
        if let Some(s) = node.as_any().downcast_ref::<IRNodeSingle>() {
            return match s.inst {
                IRBLOCKR | IRLIST => self.l1_of(s.subx.as_ref()),
                NOT | TLIST | TMAP | TNIL => crate::ir::L1Ty::Scalar(ValueTy::Bool),
                // Literal cast wrappers (`push_num` wide literals and the
                // `1u64` suffix form): the width is the cast's own.
                CU8 => crate::ir::L1Ty::Scalar(ValueTy::U8),
                CU16 => crate::ir::L1Ty::Scalar(ValueTy::U16),
                CU32 => crate::ir::L1Ty::Scalar(ValueTy::U32),
                CU64 => crate::ir::L1Ty::Scalar(ValueTy::U64),
                CU128 => crate::ir::L1Ty::Scalar(ValueTy::U128),
                CBYTES => crate::ir::L1Ty::Scalar(ValueTy::Bytes),
                inst => super::call::unmodeled_opcode_l1(inst),
            };
        }
        if let Some(p) = node.as_any().downcast_ref::<IRNodeParams>() {
            return match p.inst {
                // Bytes literals (`push_bytes`).
                PBUF | PBUFL => crate::ir::L1Ty::Scalar(ValueTy::Bytes),
                inst => super::call::unmodeled_opcode_l1(inst),
            };
        }
        if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1>() {
            return match p.inst {
                GET => self.slot_ty(p.para),
                // `push_num`'s 4..=255 literal.
                PU8 => crate::ir::L1Ty::Scalar(ValueTy::U8),
                inst => {
                    // Catalog builtins ride this shape (NTENV/ACTENV/ACTVIEW/
                    // ACTION; D6: wildcard, no exhaustive obligation).
                    super::call::builtin_param1_l1(p)
                        .unwrap_or_else(|| super::call::unmodeled_opcode_l1(inst))
                }
            };
        }
        if let Some(p) = node.as_any().downcast_ref::<IRNodeParam2>() {
            return match p.inst {
                // `PU16` literals (push_num 256..=65535) — covered by the
                // literal width mechanism pre-C2.
                PU16 => crate::ir::L1Ty::Scalar(ValueTy::U16),
                inst => super::call::unmodeled_opcode_l1(inst),
            };
        }
        if let Some(d) = node.as_any().downcast_ref::<IRNodeDouble>() {
            return self.double_node_l1(d);
        }
        if let Some(tr) = node.as_any().downcast_ref::<IRNodeTriple>() {
            return self.triple_node_l1(tr);
        }
        if let Some(leaf) = node.as_any().downcast_ref::<IRNodeLeaf>() {
            return match leaf.inst {
                PNBUF => crate::ir::L1Ty::Scalar(ValueTy::Bytes),
                PNIL => crate::ir::L1Ty::Scalar(ValueTy::Nil),
                // Bool literals (`true` / `false`).
                PTRUE | PFALSE => crate::ir::L1Ty::Scalar(ValueTy::Bool),
                // Bare numeric literals 0..=3 (the existing width mechanism,
                // plan §8.6 item 3).
                P0 | P1 | P2 | P3 => crate::ir::L1Ty::Scalar(ValueTy::U8),
                GET0 => self.slot_ty(0),
                GET1 => self.slot_ty(1),
                GET2 => self.slot_ty(2),
                GET3 => self.slot_ty(3),
                inst => super::call::unmodeled_opcode_l1(inst),
            };
        }
        if let Some(ct) = node.as_any().downcast_ref::<IRNodeParam1Single>() {
            return match ct.inst {
                // CTO wrappers (bool/address casts): the result type is the
                // immediate. A corrupt immediate (never parse-reachable) is
                // an unmodeled shape.
                CTO => match crate::value::ValueTy::build(ct.para) {
                    Ok(ty) => crate::ir::L1Ty::Scalar(ty),
                    Err(_) => super::call::unmodeled_opcode_l1(CTO),
                },
                // TIS checks.
                TIS => crate::ir::L1Ty::Scalar(ValueTy::Bool),
                inst => {
                    // Catalog builtins ride this shape (NTFUNC/NTCTL/ACTVIEW/
                    // ACTION; D6: wildcard).
                    super::call::builtin_param1_single_l1(ct)
                        .unwrap_or_else(|| super::call::unmodeled_opcode_l1(inst))
                }
            };
        }
        // Other wrapper shapes (Quad/Quint/Param1Double/…, fragments): no
        // expression producer is modeled on them; `builtin_node_l1` answers
        // any exotic builtin carrier and everything else is Opaque.
        super::call::builtin_node_l1(node).unwrap_or(crate::ir::L1Ty::Opaque)
    }

    /// Binary-op shape (C2): modeled rules first — arithmetic on uint scalars
    /// (`widest`), comparisons/logic, `CAT`; a modeled rule whose operands
    /// violate it stays `Unknown` (hard error, e.g. `Point + 1`); everything
    /// else delegates to the exhaustive classifier (the IrFn table answers
    /// for its opcodes).
    fn double_node_l1(&self, d: &IRNodeDouble) -> crate::ir::L1Ty {
        use Bytecode::*;
        match d.inst {
            ADD | SUB | MUL | DIV | MOD | POW | BSHL | BSHR | BAND | BOR | BXOR => {
                if let (Some(a), Some(b)) = (
                    self.l1_of(d.subx.as_ref()).scalar(),
                    self.l1_of(d.suby.as_ref()).scalar(),
                ) && a.is_uint()
                    && b.is_uint()
                {
                    if let Some(r) = widest(uint_rank(a), uint_rank(b)) {
                        return crate::ir::L1Ty::Scalar(rank_ty(r));
                    }
                }
                // Modeled rule, operands violate it (`Point + 1`): Unknown.
                crate::ir::L1Ty::Unknown
            }
            EQ | NEQ | LT | LE | GT | GE | AND | OR => crate::ir::L1Ty::Scalar(ValueTy::Bool),
            CAT => crate::ir::L1Ty::Scalar(ValueTy::Bytes),
            // M3-container (plan §3.6): reading `l[i]` → `T`, `m[k]` → `V`
            // directly from the unwrapped `ITEMGET` node (preserves
            // `l[i] = v`, `l[i].x = v`, and rv64 lowering with zero bytes).
            // A known receiver that cannot be indexed is a modeled-rule
            // violation (`Point[0]` → Unknown); a merely-unpinned receiver
            // (`d[0]` on a bare `list`) is a table-unmodeled shape (delegate).
            ITEMGET => match self.l1_of(d.subx.as_ref()) {
                crate::ir::L1Ty::List(elem) => elem.to_l1(),
                crate::ir::L1Ty::Map(_, val) => val.to_l1(),
                recv if recv.is_known() => crate::ir::L1Ty::Unknown,
                _ => super::call::unmodeled_opcode_l1(ITEMGET),
            },
            inst => super::call::unmodeled_opcode_l1(inst),
        }
    }

    /// Ternary shape (C2): `CHOOSE`/`IRIFR` propagate the branch type when
    /// both branches agree exactly (degrade to `Dynamic`), `ITEMSET` keeps
    /// its container receiver; the rest delegates.
    fn triple_node_l1(&self, tr: &IRNodeTriple) -> crate::ir::L1Ty {
        use Bytecode::*;
        match tr.inst {
            CHOOSE | IRIFR => {
                let a = self.l1_of(tr.suby.as_ref());
                let b = self.l1_of(tr.subz.as_ref());
                if a.is_known() && a.exact_eq(&b) {
                    a
                } else {
                    crate::ir::L1Ty::Dynamic
                }
            }
            ITEMSET => {
                let recv = self.l1_of(tr.subx.as_ref());
                if recv.is_container() {
                    recv
                } else {
                    // Pre-C2 fall-through consulted the builtin table here
                    // (item_set -> Compo); the delegation keeps that verdict.
                    super::call::unmodeled_opcode_l1(ITEMSET)
                }
            }
            inst => super::call::unmodeled_opcode_l1(inst),
        }
    }

    /// The receiver kind of a field-access base (plan §8.10 write-back law).
    fn field_base_kind(node: &dyn IRNode) -> crate::ir::FieldBaseKind {
        use Bytecode::*;
        if let Some(leaf) = node.as_any().downcast_ref::<IRNodeLeaf>() {
            let idx = match leaf.inst {
                GET0 => Some(0u8),
                GET1 => Some(1u8),
                GET2 => Some(2u8),
                GET3 => Some(3u8),
                _ => None,
            };
            if let Some(idx) = idx {
                return crate::ir::FieldBaseKind::Slot(idx);
            }
        }
        if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1>()
            && p.inst == GET
        {
            return crate::ir::FieldBaseKind::Slot(p.para);
        }
        if let Some(d) = node.as_any().downcast_ref::<IRNodeDouble>()
            && d.inst == ITEMGET
        {
            return crate::ir::FieldBaseKind::ItemGet;
        }
        crate::ir::FieldBaseKind::Opaque
    }

    fn parse_integer_with_suffix_literal(&mut self, n: u128, kw: KwTy) -> Ret<Box<dyn IRNode>> {
        let num_node = push_num(n);
        let token = Token::Keyword(kw);
        let Some((ty, inst)) = Self::parse_uint_suffix_cast(&token) else {
            return Ok(num_node);
        };
        Self::check_uint_literal_overflow(n, ty).map_err(|e| self.err_here(e.to_string()))?;
        // `push_num` already wraps range-wide literals in their natural cast
        // (`1e29u128` → CU128(PBUF)); the suffix must not stack a second one,
        // or the decompiled text and the source would compile to different IR.
        if Self::literal_cast_inst(num_node.as_ref()) == Some(inst) {
            return Ok(num_node);
        }
        Ok(push_single(inst, num_node))
    }

    fn parse_group_expr(&mut self) -> Ret<Box<dyn IRNode>> {
        let expr = self.with_ternary_true_branch(false, |s| {
            s.with_expect_retval(true, |s| s.parse_required_item())
        })?;
        expr.checkretval()?;
        self.cursor
            .expect_partition(')', "(..) expression format invalid")?;
        Ok(Box::new(IRNodeWrapOne { node: expr }))
    }

    fn parse_list_container(
        &mut self,
        open: char,
        close: char,
        err_msg: &'static str,
    ) -> Ret<Box<dyn IRNode>> {
        let subs = self.parse_value_container(open, close, err_msg)?;
        self.build_list_node(subs)
    }

    fn parse_list_literal(&mut self) -> Ret<Box<dyn IRNode>> {
        let subs = self.parse_opened_value_container(']', "list literal format invalid")?;
        self.build_list_node(subs)
    }

    fn parse_keyword_list_literal(&mut self) -> Ret<Box<dyn IRNode>> {
        self.parse_list_container('{', '}', "list statement format invalid")
    }

    /// D-S9 (plan §8.9): `tuple { a, b, c }` is the one composite tuple
    /// production — the same `head "{" items "}"` family as `list { .. }` /
    /// `map { .. }`. The call-shaped `tuple(a, b)` form is retired with a
    /// directed error (same law as the §7.2 `inner` retirement), and the
    /// empty form is rejected at parse time (a zero-width tuple has no value
    /// family). The lowered bytes equal the retired call form's: values in
    /// order, then the element count and `PACKTUPLE`.
    fn parse_tuple_literal(&mut self) -> Ret<Box<dyn IRNode>> {
        if matches!(self.cursor.peek(), Some(Token::Partition('('))) {
            return Err(self.err_here(
                "'tuple(a, b)' is retired — write the composite literal `tuple { a, b }` \
                 (plan §8.9 D-S9; `[a, b]` stays the list shorthand)",
            ));
        }
        let subs = self.parse_value_container('{', '}', "tuple statement format invalid")?;
        if subs.is_empty() {
            return Err(self.err_here(
                "tuple { } cannot be empty — a tuple needs at least one element \
                 (plan §8.9 D-S9)",
            ));
        }
        super::call::pack_explicit_tuple(subs)
    }

    fn parse_map_literal(&mut self) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        let pairs = self.parse_key_value_container('{', '}', "map format invalid")?;
        let mut subs = Vec::with_capacity(pairs.len() * 2 + 2);
        for (key, value) in pairs {
            subs.push(key);
            subs.push(value);
        }
        if subs.is_empty() {
            return Ok(push_inst(NEWMAP));
        }
        let count = subs.len();
        subs.push(push_num(count as u128));
        subs.push(push_inst(PACKMAP));
        Ok(Box::new(Self::build_irlist(subs)?))
    }

    fn parse_if_expr(&mut self) -> Ret<Box<dyn IRNode>> {
        // The condition's `{` opens the block — never a `Name { .. }`
        // composite literal (`if x { .. }` reads the block).
        let cond = self.with_cond_block_ctx(true, |s| s.parse_required_item())?;
        cond.checkretval()?;
        let keep_retval = self.mode.expect_retval;
        // A spliced helper used in expression position (`signed(a) == 1`)
        // still contains statement `if cond { return 1 }` without else,
        // followed by a later `return`. Parse that as a statement if so
        // `return` inside is an early splice exit (WP-R6). `if … else …`
        // as the whole helper body stays an if-expression (golden tests).
        let has_else = self.cursor.group_followed_by_else();
        let then_keep = keep_retval && has_else;
        let before = self.slot_tys.clone();
        let then_block = Box::new(self.parse_group_block(then_keep)?);
        let after_then = self.slot_tys.clone();
        let then_term = Self::is_strong_terminator(&*then_block)
            || (self.mode.in_splice && super::splice::splice_terminates(&*then_block));
        let mut node = IRNodeTriple {
            hrtv: then_keep,
            inst: maybe!(then_keep, Bytecode::IRIFR, Bytecode::IRIF),
            subx: cond,
            suby: then_block,
            subz: IRNodeLeaf::nop_box(),
        };
        if !self.cursor.eat_keyword(KwTy::Else) {
            if keep_retval && !self.mode.in_splice {
                return Err(self.err_here(
                    "if expression must have else branch; hint: add `else { .. }`                      or use the statement form",
                ));
            }
            // Plan §3.2 control-flow join: if the then-branch does not
            // terminate, join outer unannotated slot types with pre-if state
            // (mismatches degrade to Dynamic).
            self.slot_tys = if then_term {
                before
            } else {
                self.join_slot_tys(&before, &after_then)
            };
            return Ok(Box::new(node));
        }
        // Else branch sees the pre-if slot types, not then-branch mutations.
        self.slot_tys = before;
        node.subz = if self.cursor.eat_keyword(KwTy::If) {
            self.with_expect_retval(keep_retval, |s| s.parse_if_expr())?
        } else {
            Box::new(self.parse_group_block(keep_retval)?)
        };
        let after_else = self.slot_tys.clone();
        let else_term = Self::is_strong_terminator(&*node.subz)
            || (self.mode.in_splice && super::splice::splice_terminates(&*node.subz));
        self.slot_tys = match (then_term, else_term) {
            (true, false) => after_else,
            (false, true) => after_then,
            (false, false) => self.join_slot_tys(&after_then, &after_else),
            (true, true) => after_else,
        };
        Ok(Box::new(node))
    }

    fn parse_while_expr(&mut self) -> Ret<Box<dyn IRNode>> {
        // Plan §3.2 control-flow join for loops: if the loop body
        // heterogeneously reassigns any outer unannotated variable, that slot
        // must be treated as `Dynamic` both inside the loop body (for back-edge
        // iterations) and after the loop exits. A monotone fixpoint re-parse
        // runs a second pass ONLY when an outer slot degrades to Dynamic
        // (homogeneous loops like `sum += i` / `p = Point {..}` finish in 1
        // pass with zero degradation).
        let start_cursor = self.cursor.pos();
        let start_symbols = self.symbols.clone();
        let start_slot_used = self.slot_used.clone();
        let start_libs = self.libs.clone();
        let start_local_alloc = self.local_alloc;
        let start_local_max = self.local_max;
        let start_source_map = self.emit.source_map.clone();
        let start_warnings_len = self.emit.warnings.len();
        let start_hygiene = self.hygiene;
        let start_splice_early = self.splice_ctx.as_ref().map(|c| c.borrow().early_count);

        let mut loop_entry_tys = self.slot_tys.clone();
        let max_passes = self.slots.len() + 2;
        for pass in 0..max_passes {
            self.slot_tys = loop_entry_tys.clone();
            // Same `{`-is-a-block arbitration as `if` (see parse_if_expr).
            let cond = self.with_cond_block_ctx(true, |s| s.parse_required_item())?;
            cond.checkretval()?;
            let body = self.with_loop_scope(|s| Ok(Box::new(s.parse_group_block(false)?)))?;
            let joined = self.join_slot_tys(&loop_entry_tys, &self.slot_tys);
            if self.slot_tys_same_state(&loop_entry_tys, &joined) || pass + 1 == max_passes {
                self.slot_tys = joined;
                return Ok(push_double_box(Bytecode::IRWHILE, cond, body));
            }
            // Outer unannotated slot(s) degraded to Dynamic — rewind and
            // re-parse with the degraded entry types so the body sees Dynamic.
            loop_entry_tys = joined;
            self.cursor.set_pos(start_cursor);
            self.symbols = start_symbols.clone();
            self.slot_used = start_slot_used.clone();
            self.libs = start_libs.clone();
            self.local_alloc = start_local_alloc;
            self.local_max = start_local_max;
            self.emit.source_map = start_source_map.clone();
            self.emit.warnings.truncate(start_warnings_len);
            self.hygiene = start_hygiene;
            if let (Some(ctx), Some(cnt)) = (&self.splice_ctx, start_splice_early) {
                ctx.borrow_mut().early_count = cnt;
            }
        }
        unreachable!()
    }

    fn try_parse_postfix(&mut self, left: &mut Box<dyn IRNode>) -> Ret<bool> {
        match self.cursor.peek() {
            // §8.6 (pre-M2): `.field` chains the field-access suffix onto any
            // evaluated receiver (`l[0].x`, `(e).x`, `f(k).x`, and the tail of
            // `r.a.x`). Only a bare identifier's first dot goes through the
            // selector-call dispatch in `parse_identifier_expr`.
            Some(Token::Keyword(KwTy::Dot)) => {
                self.cursor.next()?;
                let receiver = std::mem::replace(left, push_empty());
                *left = self.parse_field_suffix(receiver)?;
                return Ok(true);
            }
            Some(Token::Partition('[')) => {
                // C2/D8 (plan §8.8): the struct base is closed — `p[0]` /
                // `q[0]` never reach the runtime keyed access; the escape is
                // the explicit `p as bytes` / `q as list`.
                match self.l1_of(left.as_ref()) {
                    crate::ir::L1Ty::Struct(_) => {
                        return Err(self.err_here(
                            "a struct value has no index access: the bytes base is closed \
                             (plan §8.8 C2/D8) — reach it explicitly with `p as bytes`, e.g. \
                             (p as bytes)[0]",
                        ));
                    }
                    crate::ir::L1Ty::RefStruct(_) => {
                        return Err(self.err_here(
                            "a reference-form struct has no index access: the list base is closed \
                             (plan §8.8 C2/D8) — reach it explicitly with `q as list`, e.g. \
                             (q as list)[0]",
                        ));
                    }
                    _ => {}
                }
                self.cursor.next()?;
                left.checkretval()?;
                let key = self.parse_required_item()?;
                key.checkretval()?;
                self.cursor
                    .expect_partition(']', "item get statement format invalid")?;
                // M3-container (plan §3.6 D9): exact map key check (`m[k]`
                // requires `S_k ≡ K`, zero implicit cast) and list index check.
                let recv_l1 = self.l1_of(left.as_ref());
                self.check_container_index_read(&recv_l1, key.as_ref(), "index access")?;
                let receiver = std::mem::replace(left, push_empty());
                *left = Box::new(IRNodeDouble {
                    hrtv: true,
                    inst: Bytecode::ITEMGET,
                    subx: receiver,
                    suby: key,
                });
                return Ok(true);
            }
            Some(Token::Keyword(
                kw @ (KwTy::Assign | KwTy::AsgAdd | KwTy::AsgSub | KwTy::AsgMul | KwTy::AsgDiv),
            )) => {
                let token = Token::Keyword(*kw);
                self.cursor.next()?;
                let value = self.parse_required_item()?;
                value.checkretval()?;
                *left = if let Some(name) = Self::assign_target_name(left.as_ref()) {
                    match token {
                        Token::Keyword(KwTy::Assign) => self.save_local(&name, value)?,
                        _ => self.assign_local(&name, value, token)?,
                    }
                } else if let Some(field) = Self::assign_field_target(left.as_ref()) {
                    // `p.x = v` / `p.x += v` (plan §3.5/§8.10): the target is a
                    // value-form struct field read — patch (fixed) or rebuild
                    // (varlen) on the slot, exact-width checked (D3).
                    self.assign_field(field, value, token)?
                } else if let Some((receiver, index)) = Self::assign_item_target(left.as_ref()) {
                    // `l[i] = v` / `l[i][j] = v` / `l[i] += v`: the target is the
                    // ITEMGET built by the `[` postfix; locals above stay PUT/XOP.
                    // M3-container (plan §3.6 D3/D9): exact element/value check
                    // for typed `list<T>` / `map<K, V>` receivers, zero bytes.
                    let recv_l1 = self.l1_of(receiver.as_ref());
                    self.check_container_index_write(&recv_l1, value.as_ref(), &token)?;
                    match token {
                        Token::Keyword(KwTy::Assign) => {
                            Self::build_item_set_node(receiver, index, value)
                        }
                        _ => self.assign_item(receiver, index, value, token)?,
                    }
                } else {
                    return errf!("assign statement format invalid");
                };
                return Ok(true);
            }
            Some(Token::Keyword(KwTy::As)) => {
                self.cursor.next()?;
                left.checkretval()?;
                // `as ref <Name>` (plan §3.7/§8.4/R7): reference-form decode.
                if matches!(self.cursor.peek(), Some(Token::Keyword(KwTy::Ref))) {
                    self.cursor.next()?;
                    let name_tok = self.cursor.next()?;
                    let Some(name) = name_tok.ident_text() else {
                        return Err(self.err_here(format!(
                            "expected a declared struct name after `as ref`, got {}",
                            crate::lang::token_desc(&name_tok)
                        )));
                    };
                    let Some(schema) = self.struct_schema(name) else {
                        return Err(self.err_here(format!(
                            "`as ref {name}`: '{name}' is not a declared struct in scope"
                        )));
                    };
                    let taken = std::mem::replace(left, push_empty());
                    let src_l1 = self.l1_of(taken.as_ref());
                    let node = self.build_ref_struct_decode(taken, schema, &src_l1)?;
                    *left = node;
                    return Ok(true);
                }
                let token = self.cursor.next()?;
                // M3-container (plan §3.6/§3.7 D9): `e as list<T>` /
                // `e as map<K, V>` compile-time container retyping (zero
                // bytecode, rejects impossible known sources such as scalars
                // or value-form structs); `e as tuple<...>` is rejected.
                if matches!(self.cursor.peek(), Some(Token::Operator(OpTy::LT)))
                    && let Token::Keyword(head @ (KwTy::List | KwTy::Map | KwTy::Tuple)) = token
                {
                    let target_l1 = self.parse_container_type_args(head)?;
                    let src_l1 = self.l1_of(left.as_ref());
                    let possible = match (&src_l1, &target_l1) {
                        (
                            crate::ir::L1Ty::Unknown
                            | crate::ir::L1Ty::Dynamic
                            | crate::ir::L1Ty::Opaque,
                            _,
                        ) => true,
                        (crate::ir::L1Ty::Scalar(ValueTy::Compo), _) => true,
                        (crate::ir::L1Ty::List(_), crate::ir::L1Ty::List(_)) => true,
                        (crate::ir::L1Ty::Map(_, _), crate::ir::L1Ty::Map(_, _)) => true,
                        (crate::ir::L1Ty::RefStruct(_), crate::ir::L1Ty::List(_)) => true,
                        _ => false,
                    };
                    if !possible {
                        return Err(self.err_here(format!(
                            "cannot cast `{}` to `{}` (plan §3.7: impossible runtime conversion)",
                            l1_desc(&src_l1),
                            l1_desc(&target_l1)
                        )));
                    }
                    let node = std::mem::replace(left, push_empty());
                    *left = Box::new(IRNodeTyped {
                        hrtv: true,
                        node,
                        l1: target_l1,
                    });
                    return Ok(true);
                }
                // `q as list` (plan §3.7/R4): zero-instruction live Rc alias to
                // the backing list of a reference-form struct.
                if token == Token::Keyword(KwTy::List) {
                    match self.l1_of(left.as_ref()) {
                        crate::ir::L1Ty::RefStruct(_) => {
                            let node = std::mem::replace(left, push_empty());
                            *left = Box::new(IRNodeTyped {
                                hrtv: true,
                                node,
                                l1: crate::ir::L1Ty::Scalar(ValueTy::Compo),
                            });
                            return Ok(true);
                        }
                        crate::ir::L1Ty::Struct(s) => {
                            return Err(self.err_here(format!(
                                "cannot cast value-form struct '{}' to `list`: its backing \
                                 representation is `bytes` (plan §3.7)",
                                s.name
                            )));
                        }
                        _ => {
                            return errf!("<as> expression format invalid");
                        }
                    }
                }
                // Struct target (plan §3.7/§8.10): `b as Point` is a decode
                // (source guard + shape assert + address eager checks);
                // `q as Point` freezes a reference-form struct;
                // `p as bytes` on a struct source is the zero-instruction
                // identity erasure (D-S2); a same-name re-attach is free.
                if let Some(name) = token.ident_text()
                    && let Some(schema) = self.struct_schema(name)
                {
                    let taken = std::mem::replace(left, push_empty());
                    let src_l1 = self.l1_of(taken.as_ref());
                    let (node, _l1) = self.build_struct_conversion(taken, schema, &src_l1)?;
                    *left = node;
                    return Ok(true);
                }
                let Some(target_ty) = Self::parse_scalar_value_ty(&token) else {
                    return errf!("<as> expression format invalid");
                };
                // D-S2 (plan §8.10): `p as bytes` on a value-form struct is the
                // zero-instruction identity erasure; `q as bytes` on a ref struct
                // freezes it to framed bytes (R4).
                if target_ty == ValueTy::Bytes {
                    match self.l1_of(left.as_ref()) {
                        crate::ir::L1Ty::Struct(_) => {
                            let node = std::mem::replace(left, push_empty());
                            *left = Box::new(IRNodeTyped {
                                hrtv: true,
                                node,
                                l1: crate::ir::L1Ty::Scalar(ValueTy::Bytes),
                            });
                            return Ok(true);
                        }
                        crate::ir::L1Ty::RefStruct(schema) => {
                            let node = std::mem::replace(left, push_empty());
                            let frozen = self.build_ref_freeze(node, &schema)?;
                            *left = Box::new(IRNodeTyped {
                                hrtv: true,
                                node: frozen,
                                l1: crate::ir::L1Ty::Scalar(ValueTy::Bytes),
                            });
                            return Ok(true);
                        }
                        _ => {}
                    }
                }
                Self::check_literal_as_cast(left.as_ref(), target_ty)
                    .map_err(|e| self.err_here(e.to_string()))?;
                // The explicit cast node must survive even when the literal's
                // natural width already matches the target: `1 as u8` and
                // `1u8` are the same program and must serialize identically,
                // and the decompiled `N as u8` text must recompile to the
                // same IR. Only an existing cast to the SAME target collapses
                // (`(Nu8) as u8`), so casts never nest. Types without a cast
                // instruction (address, bool) always take the CTO path.
                let already_cast_to_target = match Self::target_cast_inst(target_ty) {
                    Some(want) => Self::literal_cast_inst(left.as_ref()) == Some(want),
                    None => false,
                };
                if !already_cast_to_target {
                    let node = std::mem::replace(left, push_empty());
                    *left = Self::build_cast_node(node, target_ty);
                }
                return Ok(true);
            }
            Some(Token::Keyword(KwTy::Is)) => {
                self.cursor.next()?;
                left.checkretval()?;
                let mut is_not = false;
                let mut token = self.cursor.next()?;
                if token == Token::Keyword(KwTy::Not) {
                    is_not = true;
                    token = self.cursor.next()?;
                }
                let source = std::mem::replace(left, push_empty());
                // M3-container (plan §3.6 D9): `is` checks runtime tags only
                // (`TLIST` / `TMAP`); generic `is list<T>` / `is map<K, V>` /
                // `is tuple<...>` cannot be tested at runtime.
                if matches!(self.cursor.peek(), Some(Token::Operator(OpTy::LT)))
                    && matches!(token, Token::Keyword(KwTy::List | KwTy::Map | KwTy::Tuple))
                {
                    let kw_name = crate::lang::token_desc(&token);
                    return Err(self.err_here(format!(
                        "`is` does not support parameterized container type {kw_name}<...> \
                         (plan §3.6 D9 — container element types are compile-time only with \
                         no runtime tag); write plain `is list` or `is map` instead"
                    )));
                }
                let mut node = match &token {
                    Token::Keyword(KwTy::List) => push_single(Bytecode::TLIST, source),
                    Token::Keyword(KwTy::Map) => push_single(Bytecode::TMAP, source),
                    Token::Keyword(KwTy::Ref) => {
                        let name = self
                            .cursor
                            .next()
                            .ok()
                            .and_then(|t| t.ident_text().map(|s| s.to_string()))
                            .unwrap_or_else(|| "<Struct>".to_string());
                        return Err(self.err_here(format!(
                            "`is` does not support reference-form struct type 'ref {name}' \
                             (plan §8.3 D11 — the reference form's identity is erasable); \
                             decode with `as ref {name}` instead and let the shape assertion \
                             fail loudly"
                        )));
                    }
                    Token::Identifier(name) | Token::RawIdentifier(name) => {
                        // D11 (plan §3.8): `e is <Struct>` is a compile error —
                        // the value form carries no runtime type label and the
                        // reference form's identity is erasable; there is no
                        // runtime `is` judgement to make.
                        if self.struct_schema(name).is_some() {
                            return Err(self.err_here(format!(
                                "'{name}' is a struct: `is` does not support struct types \
                                 (plan §8.3 D11 — the value form has no runtime type tag and \
                                 the reference form's identity is erasable); decode with \
                                 `as {name}` instead and let the shape assertion fail loudly"
                            )));
                        }
                        let Ok(ty) = ValueTy::from_name(name) else {
                            return errf!("<is> expression format invalid");
                        };
                        Self::build_is_node(source, ty)
                    }
                    _ => {
                        let Some(ty) = Self::parse_scalar_value_ty(&token).or_else(|| {
                            maybe!(token == Token::Keyword(KwTy::Nil), Some(ValueTy::Nil), None)
                        }) else {
                            return errf!("<is> expression format invalid");
                        };
                        Self::build_is_node(source, ty)
                    }
                };
                if is_not {
                    node = push_single(Bytecode::NOT, node);
                }
                *left = node;
                return Ok(true);
            }
            _ => {}
        }
        Ok(false)
    }

    fn peek_binary_operator(&self) -> Option<OpTy> {
        match self.cursor.peek() {
            Some(Token::Operator(op)) if *op != OpTy::NOT => Some(*op),
            Some(Token::Keyword(KwTy::And)) => Some(OpTy::AND),
            Some(Token::Keyword(KwTy::Or)) => Some(OpTy::OR),
            _ => None,
        }
    }

    fn assign_target_name(node: &dyn IRNode) -> Option<String> {
        if let Some(ir) = node.as_any().downcast_ref::<IRNodeParam1>() {
            return Some(ir.as_text().clone());
        }
        node.as_any()
            .downcast_ref::<IRNodeLeaf>()
            .map(|ir| ir.as_text().clone())
    }

    /// A value-form struct field read as an assignment target (`p.x = v`):
    /// recognized by the [`IRNodeFieldRead`] wrapper the field access built.
    fn assign_field_target(node: &dyn IRNode) -> Option<IRNodeFieldRead> {
        node.as_any().downcast_ref::<IRNodeFieldRead>().cloned()
    }

    /// `l[i] = v` (and `l[i][j] = v`, `b[i] = v`, `m[k] = v`): the assignment
    /// target is the ITEMGET built by the `[` postfix. `l[i] = v` and
    /// `item_set(l, i, v)` compile to the same ITEMSET. An existing map key is
    /// overwritten in place; `b[i] = v` is also ITEMSET (a bytes receiver fails
    /// at runtime with CompoOpNotMatch, not at parse time). Returns the
    /// receiver and index — the whole `l[i]` tree is replaced, so each is
    /// evaluated exactly once.
    fn assign_item_target(node: &dyn IRNode) -> Option<(Box<dyn IRNode>, Box<dyn IRNode>)> {
        let get = node.as_any().downcast_ref::<IRNodeDouble>()?;
        if get.inst != Bytecode::ITEMGET {
            return None;
        }
        Some((clone_box(get.subx.as_ref()), clone_box(get.suby.as_ref())))
    }

    /// ITEMSET(receiver, index, value): container on the stack bottom, index
    /// and value above it; the container stays on the stack (statement
    /// contexts POP it).
    fn build_item_set_node(
        receiver: Box<dyn IRNode>,
        index: Box<dyn IRNode>,
        value: Box<dyn IRNode>,
    ) -> Box<dyn IRNode> {
        Box::new(IRNodeTriple {
            hrtv: true,
            inst: Bytecode::ITEMSET,
            subx: receiver,
            suby: index,
            subz: value,
        })
    }

    /// `l[i] += v` & co — no new opcode and no hidden locals. The lowering is
    /// stack-only, RHS-first (matching C++17/Rust and the local `XOP` path),
    /// and a statement: like the local `x += v` (`XOP`/`PUT` leave no value),
    /// it yields nothing, so `return l[i] += v` is a compile error.
    ///
    /// ```text
    /// value            [v]                  rhs is evaluated first
    /// receiver         [v,r]
    /// index            [v,r,i]
    /// DUPN 2           [v,r,i,r,i]
    /// ITEMGET          [v,r,i,item]         element read only after the rhs
    /// ROLL 3           [r,i,item,v]         rolls the rhs to the top
    /// <ADD/SUB/MUL/DIV> [r,i,result]
    /// ITEMSET          [container]          writes back in place
    /// POP              []                   discard the container; statement
    /// ```
    ///
    /// Each child subtree appears exactly once in the IR (one evaluation of
    /// each child). Receiver and index are duplicated on the runtime stack via
    /// `DUPN`, not re-evaluated. The trailing `POP` discards the container the
    /// `ITEMSET` write leaves, so the whole form has no return value; the raw
    /// fragment's `hasretval=false` is honest because this explicit successor
    /// drops its result. Plain `l[i] = v` / `item_set(...)` still return the
    /// receiver container (F10) — only the compound form is a statement. The
    /// arithmetic reuses the interpreter's ADD/XOP path: mixed uint widths
    /// widen to the common width and succeed; non-uint operands fail with
    /// `CastFail` 71; same-width overflow fails with `Arithmetic` 90. The
    /// parser does not pre-restrict operand types.
    fn assign_item(
        &mut self,
        receiver: Box<dyn IRNode>,
        index: Box<dyn IRNode>,
        value: Box<dyn IRNode>,
        op: Token,
    ) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        use KwTy::*;
        let inst = match op {
            Token::Keyword(AsgAdd) => ADD,
            Token::Keyword(AsgSub) => SUB,
            Token::Keyword(AsgMul) => MUL,
            Token::Keyword(AsgDiv) => DIV,
            _ => return errf!("assign statement format invalid"),
        };
        // DUPN/SWAP are multi-output and have no standalone serializable IR
        // node, so the stack shuffle rides a fixed, verified `IRNodeBytecodes`
        // payload instead of losing the shape through serialization. The
        // fragment and the decompiler matcher share `lang::compound`.
        let raw_codes = crate::lang::compound::item_compound_raw(inst)
            .ok_or_else(|| sys::Error::normal("assign statement format invalid"))?;
        let raw: Box<dyn IRNode> =
            Box::new(IRNodeBytecodes::new(raw_codes.to_vec()).map_err(|e| e.to_string())?);
        // The fragment's `ITEMSET` leaves the receiver container on the stack.
        // An explicit `POP` discards it, making the compound form a statement
        // with no return value (like the local `XOP` path). This replaces the
        // old `ROLL 0` identity retval-marker: the discard is now real and the
        // raw fragment's `hasretval=false` is correct, so no marker is needed.
        let discard: Box<dyn IRNode> = push_inst_noret(POP);
        let subs = vec![value, receiver, index, raw, discard];
        Ok(Box::new(Self::build_irlist(subs)?))
    }

    fn parse_scalar_value_ty(token: &Token) -> Option<ValueTy> {
        match token {
            Token::Keyword(KwTy::Bool) => Some(ValueTy::Bool),
            Token::Keyword(KwTy::U8) => Some(ValueTy::U8),
            Token::Keyword(KwTy::U16) => Some(ValueTy::U16),
            Token::Keyword(KwTy::U32) => Some(ValueTy::U32),
            Token::Keyword(KwTy::U64) => Some(ValueTy::U64),
            Token::Keyword(KwTy::U128) => Some(ValueTy::U128),
            Token::Keyword(KwTy::Bytes) => Some(ValueTy::Bytes),
            Token::Keyword(KwTy::Address) => Some(ValueTy::Address),
            _ => None,
        }
    }

    // =====================================================================
    // M2-core (plan §8): value-form struct construction, field access,
    // field assignment and decode guards. Every lowering is composed from
    // the existing opcodes per the §8.10 downgrade table (D-S13 minimum),
    // with hand-written-equivalent byte pins in the tests.
    // =====================================================================

    /// `Point { x: e1, y: e2 }` (§3.5): all fields required, none extra,
    /// assembled in LAYOUT order (fixed fields in declaration order first,
    /// then the varlen fields in declaration order — V1), each field cast
    /// into its declared type (numeric construction = the same-cluster cast
    /// domain; nested struct fields ride cast-free — the inner construction
    /// already produced the exact-width bytes, S8).
    ///
    /// Lowering (§8.10): N≥1 fixed fields → per-field `cast(field_ty)` then
    /// `PU8 N; PACKLIST; ITEMCAT` (N=1 collapses to `*e*; cast; CBYTES`);
    /// each varlen field adds `cast(bytes)` + the D-S18 frame segment
    /// `DUP; SIZE; CU8; SWAP; CAT` (the `CU8` is the >255 length guard).
    fn parse_struct_construction(
        &mut self,
        schema: std::rc::Rc<StructSchema>,
    ) -> Ret<Box<dyn IRNode>> {
        // Cursor sits on `{`. Field names are compile-time names (P-key);
        // values are plain expressions.
        self.cursor
            .expect_partition('{', "struct construction format invalid")?;
        let mut given: Vec<(String, Box<dyn IRNode>)> = Vec::new();
        loop {
            self.cursor.skip_soft_separators();
            match self.cursor.peek() {
                Some(Token::Partition('}')) => {
                    self.cursor.next()?;
                    break;
                }
                None => return errf!("struct construction format invalid: missing '}}'"),
                _ => {}
            }
            let fname = self.expect_ident_name("struct field name")?;
            self.cursor.expect_keyword(
                KwTy::Colon,
                "struct construction format invalid (expected `field: value`)",
            )?;
            let value = self.parse_required_item()?;
            value.checkretval()?;
            given.push((fname, value));
            // Soft separators carry no count semantics; a missing comma
            // surfaces as the next field-name/`}` shape error.
            self.cursor.skip_soft_separators();
        }

        // All fields required, none extra (§3.5).
        if given.len() != schema.fields.len() {
            let missing: Vec<&str> = schema
                .fields
                .iter()
                .filter(|f| !given.iter().any(|(n, _)| n == &f.name))
                .map(|f| f.name.as_str())
                .collect();
            let extra: Vec<&String> = given
                .iter()
                .filter(|(n, _)| !schema.fields.iter().any(|f| &f.name == n))
                .map(|(n, _)| n)
                .collect();
            return Err(self.err_here(format!(
                "struct '{}' construction needs exactly its {} declared field(s); missing: \
                 [{}], unknown: [{}] (plan §3.5)",
                schema.name,
                schema.fields.len(),
                missing.join(", "),
                extra
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        for f in &schema.fields {
            if given.iter().filter(|(n, _)| n == &f.name).count() > 1 {
                return Err(self.err_here(format!(
                    "duplicate field '{}' in struct '{}' construction",
                    f.name, schema.name
                )));
            }
        }

        // Emit in layout order (fixed first, then varlen; declaration order
        // within each band — V1 layout law; §3.5 assembly order follows the
        // layout, which for the golden fixed-head shapes IS declaration
        // order).
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        let value_of = |name: &str, given: &[(String, Box<dyn IRNode>)]| -> Box<dyn IRNode> {
            given
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| dyn_clone::clone_box(v.as_ref()))
                .expect("field presence checked above")
        };
        let mut fixed_count = 0usize;
        let mut var_count = 0usize;
        for f in &schema.fields {
            let value = value_of(&f.name, &given);
            match &f.ty {
                crate::ir::StructFieldTy::Scalar(ValueTy::Bytes) => {
                    // Varlen field: the D-S18 frame segment over the raw
                    // value — `*v*; DUP; SIZE; CU8; SWAP; CAT`. CAT's
                    // extract_bytes handles scalar/address sources and its
                    // output is already `Bytes`, so no trailing cast is
                    // needed (D-S13 minimum: one instruction below the
                    // plan's cast+frame sketch; the `CU8` is the >255
                    // length guard).
                    var_count += 1;
                    subs.push(value);
                    subs.push(push_inst(Bytecode::DUP));
                    subs.push(push_single(Bytecode::SIZE, push_empty()));
                    subs.push(push_single(Bytecode::CU8, push_empty()));
                    subs.push(push_inst(Bytecode::SWAP));
                    subs.push(push_inst(Bytecode::CAT));
                }
                crate::ir::StructFieldTy::Scalar(scalar) => {
                    fixed_count += 1;
                    subs.push(self.construction_field_cast(&f.name, *scalar, value)?);
                }
                crate::ir::StructFieldTy::Nested(inner) => {
                    // Nested value-form field: the inner construction already
                    // produced the exact-width bytes — cast-free (S8/§8.10).
                    fixed_count += 1;
                    let l1 = self.l1_of(value.as_ref());
                    match l1.struct_name() {
                        Some(n) if n == inner => {
                            subs.push(value);
                        }
                        Some(n) => {
                            return Err(self.err_here(format!(
                                "field '{}' of struct '{}': nested struct is '{}' but the \
                                 value is '{}' — same-layout different-name structs are not \
                                 interchangeable (plan §8.3 D-S3 nominal typing)",
                                f.name, schema.name, inner, n
                            )));
                        }
                        None => {
                            return Err(self.err_here(format!(
                                "field '{}' of struct '{}': the nested struct value must be a \\
                                 known '{}' construction (plan §3.5); hint: construct it with \\
                                 {} {{ .. }}",
                                f.name, schema.name, inner, inner
                            )));
                        }
                    }
                }
            }
        }

        let node: Box<dyn IRNode> = if var_count == 0 {
            match fixed_count {
                // N=1: `*e*; cast; CBYTES` (§8.10).
                1 => {
                    let inner = subs.pop().expect("one field");
                    push_single(Bytecode::CBYTES, inner)
                }
                _ => {
                    let n = fixed_count;
                    subs.push(push_num(n as u128));
                    subs.push(push_inst(Bytecode::PACKLIST));
                    subs.push(push_inst(Bytecode::ITEMCAT));
                    Box::new(Self::build_irlist(subs)?)
                }
            }
        } else {
            // Mixed/varlen: `PU8 N; PACKLIST; ITEMCAT` over the framed
            // segments (§8.10 value-form varlen construction).
            let n = fixed_count + var_count;
            subs.push(push_num(n as u128));
            subs.push(push_inst(Bytecode::PACKLIST));
            subs.push(push_inst(Bytecode::ITEMCAT));
            // Assembly-protocol guard (CHANGES C1): the value-form total
            // must be <= 255. With `bytes` fields present the total is not
            // schema-time provable (the C10 static gate only covers the
            // fixed-width prefix), so this runtime assert is the invariant's
            // definition point at construction (MIN criterion ②). Level
            // policy per the C4 three-round registration table (row B2,
            // ruling recorded 2026-12-04: the table supersedes the one-round
            // D3-a "always inserted" wording): L2+ inserts, L0/L1 skip — an
            // oversized value stays constructible there and fails later at
            // the first decode (its frame walk carries the semantically
            // required total <= 255 check). The len8 `CU8` frame guard (row
            // B1, layout machinery) is NOT level-gated and stays always-on.
            // Loud failure in the `Error::fault` family via `AST`.
            if self.structs.guard_level.b2_assembly() {
                subs.push(push_inst(Bytecode::DUP));
                subs.push(push_single(Bytecode::SIZE, push_empty()));
                subs.push(push_num(255));
                subs.push(le_node());
                subs.push(push_single_noret(Bytecode::AST, push_empty()));
            }
            Box::new(Self::build_irlist(subs)?)
        };
        Ok(Box::new(IRNodeTyped {
            hrtv: true,
            node,
            l1: crate::ir::L1Ty::Struct(schema),
        }))
    }

    /// One construction field's same-cluster cast (§3.1/§3.5): the value
    /// must be known and inside the numeric-construction domain; the cast
    /// node comes from the existing `as` machinery (zero surprises).
    fn construction_field_cast(
        &self,
        fname: &str,
        field_ty: ValueTy,
        value: Box<dyn IRNode>,
    ) -> Ret<Box<dyn IRNode>> {
        let l1 = self.l1_of(value.as_ref());
        let Some(src) = l1.scalar() else {
            return Err(self.err_here(format!(
                "field '{fname}': the value's type is not known at compile time — a struct \
                 construction needs a known same-cluster value (plan §3.5); hint: cast it \\
                 explicitly, e.g. `as {}`",
                field_ty.name()
            )));
        };
        let same_cluster = match field_ty {
            ValueTy::U8 | ValueTy::U16 | ValueTy::U32 | ValueTy::U64 | ValueTy::U128 => {
                src.is_uint()
            }
            ValueTy::Bytes => src == ValueTy::Bytes || src == ValueTy::Address,
            ValueTy::Address => src == ValueTy::Address || src == ValueTy::Bytes,
            ValueTy::Bool => src == ValueTy::Bool,
            _ => false,
        };
        if !same_cluster {
            return Err(self.err_here(format!(
                "field '{fname}': '{}' is outside the same-cluster construction domain for \\
                 '{}' (plan §3.1/§3.5 — no cross-cluster casts like bool→uint); \\
                 hint: write the literal in the field's width or cast with `as {}`",
                src.name(),
                field_ty.name(),
                field_ty.name()
            )));
        }
        // MIN R1 (CHANGES C12): this cast is compiler-auto inserted (no `as`
        // in the user's source here), and `src` came from the strict L1
        // derivation chain — same type is a proven identity, zero
        // instructions; cross-width / Bytes↔Address keeps the full cast.
        Ok(Self::build_cast_node_auto(value, src, field_ty))
    }

    /// Reference-form struct construction `ref Name { f: v, .. }` (plan
    /// §8.2/§8.10): evaluates fields in declaration order, applies same-cluster
    /// `cast(field_ty)` per scalar field (nested value-form `Inner` stays a
    /// single scalar `bytes`), then `PU8 N; PACKLIST`.
    fn parse_ref_struct_literal(&mut self, name: String) -> Ret<Box<dyn IRNode>> {
        let Some(schema) = self.struct_schema(&name) else {
            return Err(self.err_here(format!(
                "'{name}' is not a declared struct in scope: `ref {name} {{ .. }}` never \
                 falls back to a map literal (plan §8.8 C3)"
            )));
        };
        self.cursor
            .expect_partition('{', "ref struct construction format invalid")?;
        let mut given: Vec<(String, Box<dyn IRNode>)> = Vec::new();
        loop {
            self.cursor.skip_soft_separators();
            if self.cursor.eat_partition('}') {
                break;
            }
            let fname = match self.cursor.next()? {
                Token::Identifier(n) | Token::RawIdentifier(n) => n,
                other => {
                    return Err(self.err_here(format!(
                        "expected field name in `ref {}` construction, got {}",
                        schema.name,
                        crate::lang::token_desc(&other)
                    )));
                }
            };
            self.cursor.expect_keyword(
                KwTy::Colon,
                "ref struct construction format invalid (expected `field: value`)",
            )?;
            let value = self.parse_required_item()?;
            value.checkretval()?;
            given.push((fname, value));
            self.cursor.skip_soft_separators();
        }
        if given.len() != schema.fields.len() {
            let missing: Vec<&str> = schema
                .fields
                .iter()
                .filter(|f| !given.iter().any(|(n, _)| n == &f.name))
                .map(|f| f.name.as_str())
                .collect();
            let extra: Vec<&String> = given
                .iter()
                .filter(|(n, _)| !schema.fields.iter().any(|f| &f.name == n))
                .map(|(n, _)| n)
                .collect();
            return Err(self.err_here(format!(
                "struct '{}' construction needs exactly its {} declared field(s); missing: \
                 [{}], unknown: [{}] (plan §3.5)",
                schema.name,
                schema.fields.len(),
                missing.join(", "),
                extra
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        for f in &schema.fields {
            if given.iter().filter(|(n, _)| n == &f.name).count() > 1 {
                return Err(self.err_here(format!(
                    "duplicate field '{}' in `ref {}` construction",
                    f.name, schema.name
                )));
            }
        }
        let mut subs: Vec<Box<dyn IRNode>> = Vec::with_capacity(schema.fields.len() + 2);
        for f in &schema.fields {
            let value = given
                .iter()
                .find(|(n, _)| n == &f.name)
                .map(|(_, v)| dyn_clone::clone_box(v.as_ref()))
                .expect("field presence checked above");
            match &f.ty {
                crate::ir::StructFieldTy::Scalar(scalar) => {
                    subs.push(self.construction_field_cast(&f.name, *scalar, value)?);
                }
                crate::ir::StructFieldTy::Nested(inner) => {
                    let l1 = self.l1_of(value.as_ref());
                    match l1.struct_name() {
                        Some(n) if n == inner => subs.push(value),
                        Some(other) => {
                            return Err(self.err_here(format!(
                                "field '{}': expected value-form struct '{}', got '{}' \
                                 (plan §8.5 P4: nominal struct identity)",
                                f.name, inner, other
                            )));
                        }
                        None if l1.is_known() => {
                            return Err(self.err_here(format!(
                                "field '{}': expected value-form struct '{}', got '{}' \
                                 (plan §8.5)",
                                f.name,
                                inner,
                                l1_desc(&l1)
                            )));
                        }
                        None => subs.push(value),
                    }
                }
            }
        }
        subs.push(push_num(schema.fields.len() as u128));
        subs.push(push_inst(Bytecode::PACKLIST));
        let body = Box::new(Self::build_irlist(subs)?);
        Ok(Box::new(IRNodeTyped {
            hrtv: true,
            node: body,
            l1: crate::ir::L1Ty::RefStruct(schema),
        }))
    }

    /// One `.field` link on a reference-form struct receiver (`q: ref Point`):
    /// `GET q; PU8 i; ITEMGET` (plan §8.10).
    fn ref_struct_field_read(
        &mut self,
        left: Box<dyn IRNode>,
        schema: std::rc::Rc<StructSchema>,
        name: String,
    ) -> Ret<Box<dyn IRNode>> {
        let idx = schema.field_index(&name).ok_or_else(|| {
            self.err_here(format!(
                "no field '{name}' on ref struct '{}' (fields: {})",
                schema.name,
                schema
                    .fields
                    .iter()
                    .map(|f| f.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
        let field = &schema.fields[idx];
        let (leaf, l1) = match &field.ty {
            crate::ir::StructFieldTy::Scalar(vt) => (*vt, crate::ir::L1Ty::Scalar(*vt)),
            crate::ir::StructFieldTy::Nested(inner_name) => {
                let inner_schema = schema
                    .nested_field(&name)
                    .map(|n| n.schema.clone())
                    .or_else(|| self.struct_schema(inner_name))
                    .ok_or_else(|| {
                        self.err_here(format!("unknown nested struct '{inner_name}'"))
                    })?;
                (ValueTy::Bytes, crate::ir::L1Ty::Struct(inner_schema))
            }
        };
        let read: Box<dyn IRNode> = Box::new(IRNodeDouble {
            hrtv: true,
            inst: Bytecode::ITEMGET,
            subx: dyn_clone::clone_box(left.as_ref()),
            suby: push_num(idx as u128),
        });
        // CHANGES C10/D14-a: the schema caps a struct at `MAX_STRUCT_FIELDS`
        // (128) fields, so a reference-form slot index always fits `u8` — the
        // `as u8` below can no longer silently truncate. Emission unchanged.
        debug_assert!(
            idx <= u8::MAX as usize,
            "ref field index {idx} exceeds u8: the schema field-count gate should have \
             rejected the declaration"
        );
        Ok(Box::new(IRNodeFieldRead {
            read,
            base: left,
            off: 0,
            len: 0,
            leaf,
            is_var: false,
            base_kind: crate::ir::FieldBaseKind::RefItem(idx as u8),
            l1,
        }))
    }

    /// One `.field` link on a struct-typed receiver (§8.10): fixed leaves
    /// read at the flattened offset (D-S17 3/4/5-instruction forms), nested
    /// hops flatten onto the same base, varlen fields walk the prefix chain.
    fn struct_field_read(
        &mut self,
        left: Box<dyn IRNode>,
        schema: std::rc::Rc<StructSchema>,
        name: String,
    ) -> Ret<Box<dyn IRNode>> {
        // Nested-hop flattening (S8/§8.10 nested value read): when the receiver is
        // itself a nested-struct read, the new leaf composes onto the SAME
        // base at the summed offset — single CUT/BUFSET at the leaf.
        // For `q.a.x` where `q` is `ref Rect`, `left` is `RefItem(ref_idx)` or
        // `RefNested { ref_idx }`: the read receiver is `ITEMGET(q, ref_idx)`
        // and write-back stays `RefNested { ref_idx }` with `base = q`.
        let (base_off, read_recv, write_base, base_kind) =
            match left.as_any().downcast_ref::<IRNodeFieldRead>() {
                Some(f) => match f.base_kind {
                    crate::ir::FieldBaseKind::RefItem(ref_idx) => (
                        0usize,
                        dyn_clone::clone_box(f.read.as_ref()),
                        dyn_clone::clone_box(f.base.as_ref()),
                        crate::ir::FieldBaseKind::RefNested { ref_idx },
                    ),
                    crate::ir::FieldBaseKind::RefNested { ref_idx } => (
                        f.off as usize,
                        Box::new(IRNodeDouble {
                            hrtv: true,
                            inst: Bytecode::ITEMGET,
                            subx: dyn_clone::clone_box(f.base.as_ref()),
                            suby: push_num(ref_idx as u128),
                        }) as Box<dyn IRNode>,
                        dyn_clone::clone_box(f.base.as_ref()),
                        crate::ir::FieldBaseKind::RefNested { ref_idx },
                    ),
                    _ => {
                        let b = dyn_clone::clone_box(f.base.as_ref());
                        let k = Self::field_base_kind(b.as_ref());
                        (f.off as usize, b.clone(), b, k)
                    }
                },
                None => {
                    let b = dyn_clone::clone_box(left.as_ref());
                    let k = Self::field_base_kind(b.as_ref());
                    (0usize, b.clone(), b, k)
                }
            };
        let target = schema.lookup_path(&[name.clone()]).ok_or_else(|| {
            self.err_here(format!(
                "no field '{name}' on struct '{}' (fields: {})",
                schema.name,
                schema
                    .fields
                    .iter()
                    .map(|f| f.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
        let base = read_recv;
        match target {
            crate::ir::PathTarget::Leaf(leaf) => {
                let off = (base_off + leaf.offset) as u16;
                let len = leaf.size as u16;
                let read: Box<dyn IRNode> = match leaf.ty {
                    // D-S17 u8: `recv; PU8 ost; BYTE` (3 instructions).
                    ValueTy::U8 => Box::new(IRNodeDouble {
                        hrtv: true,
                        inst: Bytecode::BYTE,
                        subx: base.clone(),
                        suby: push_num(off as u128),
                    }),
                    // D-S17 bool: `...; BYTE; CTO Bool` (4).
                    ValueTy::Bool => push_single_p1_hr(
                        true,
                        Bytecode::CTO,
                        ValueTy::Bool as u8,
                        Box::new(IRNodeDouble {
                            hrtv: true,
                            inst: Bytecode::BYTE,
                            subx: base.clone(),
                            suby: push_num(off as u128),
                        }),
                    ),
                    // D-S17 other fixed: `recv; PU8 ost; PU8 len; CUT; cast` (5).
                    _ => Self::build_cast_node(
                        Box::new(IRNodeTriple {
                            hrtv: true,
                            inst: Bytecode::CUT,
                            subx: base.clone(),
                            suby: push_num(off as u128),
                            subz: push_num(len as u128),
                        }),
                        leaf.ty,
                    ),
                };
                Ok(Box::new(IRNodeFieldRead {
                    read,
                    base: write_base,
                    off,
                    len,
                    leaf: leaf.ty,
                    is_var: false,
                    base_kind,
                    l1: crate::ir::L1Ty::Scalar(leaf.ty),
                }))
            }
            crate::ir::PathTarget::Nested(nested) => {
                let off = (base_off + nested.offset) as u16;
                let read = Box::new(IRNodeTriple {
                    hrtv: true,
                    inst: Bytecode::CUT,
                    subx: base.clone(),
                    suby: push_num(off as u128),
                    subz: push_num(nested.size as u128),
                });
                Ok(Box::new(IRNodeFieldRead {
                    read,
                    base,
                    off,
                    len: nested.size as u16,
                    leaf: ValueTy::Bytes,
                    is_var: false,
                    base_kind,
                    l1: crate::ir::L1Ty::Struct(nested.schema),
                }))
            }
            crate::ir::PathTarget::VarField { var_index } => {
                let read = self.build_var_field_read(base.clone(), &schema, var_index)?;
                // Varlen metadata rides off/len: `off` = var_index (prefix
                // walk depth), `len` = the fixed head width (the write's
                // static cursor seed).
                let head = match &schema.layout {
                    StructLayout::Varlen { head, .. } => *head as u16,
                    _ => 0,
                };
                Ok(Box::new(IRNodeFieldRead {
                    read,
                    base,
                    off: var_index as u16,
                    len: head,
                    leaf: ValueTy::Bytes,
                    is_var: true,
                    base_kind,
                    l1: crate::ir::L1Ty::Scalar(ValueTy::Bytes),
                }))
            }
        }
    }

    /// Varlen field read (§8.10 value-form varlen field read, V4 prefix chain): the
    /// dynamic offset crosses `var_index` len8 frames before the field. The
    /// walk keeps its cursor in a compiler temp slot; the receiver is
    /// evaluated once (`DUP; PUT buf`). The `CBYTES` tail is the field's
    /// `cast(bytes)` (identity on the slice, kept per the 5-instruction
    /// fixed-leaf shape).
    fn build_var_field_read(
        &mut self,
        base: Box<dyn IRNode>,
        schema: &StructSchema,
        var_index: usize,
    ) -> Ret<Box<dyn IRNode>> {
        let StructLayout::Varlen { head, .. } = &schema.layout else {
            return errf!("internal: varlen field read on a fixed schema");
        };
        let head = *head as u128;
        let buf = self.alloc_temp_slot()?;
        let len = self.alloc_temp_slot()?;
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        // Evaluate the receiver once; keep it in the temp slot.
        subs.push(base);
        subs.push(push_inst(Bytecode::DUP));
        subs.push(push_single_p1(Bytecode::PUT, buf, push_empty()));
        if var_index == 0 {
            // Static head offset: the len8 byte sits at `head`, the data at
            // `head + 1` — no cursor walk.
            subs.push(push_local_get(buf, s!("")));
            subs.push(push_num(head));
            subs.push(push_inst(Bytecode::BYTE));
            subs.push(push_single_p1(Bytecode::PUT, len, push_empty()));
            subs.push(push_local_get(buf, s!("")));
            subs.push(push_num(head + 1));
            subs.push(push_local_get(len, s!("")));
            subs.push(push_inst(Bytecode::CUT));
            subs.push(push_single(Bytecode::CBYTES, push_empty()));
        } else {
            // Prefix walk: cur = head + sum(1 + len8) over the preceding var
            // fields — each frame is `len8 ++ data`, so the len8 BYTE itself
            // counts (the decode walk has the same law).
            let cur = self.alloc_temp_slot()?;
            let wlen = self.alloc_temp_slot()?;
            // Single U8 cursor domain (CHANGES C1/D2-a): the value-form total
            // is ≤255 by invariant (construction/freeze SIZE≤255 assert +
            // decode-side total check), so `cur + 1 + len8` stays in U8.
            subs.push(push_num(head));
            subs.push(push_single_p1(Bytecode::PUT, cur, push_empty()));
            for _ in 0..var_index {
                subs.push(push_local_get(buf, s!("")));
                subs.push(push_local_get(cur, s!("")));
                subs.push(push_inst(Bytecode::BYTE));
                subs.push(push_single_p1(Bytecode::PUT, wlen, push_empty()));
                subs.push(push_local_get(cur, s!("")));
                subs.push(push_num(1));
                subs.push(push_inst(Bytecode::ADD));
                subs.push(push_local_get(wlen, s!("")));
                subs.push(push_inst(Bytecode::ADD));
                subs.push(push_single_p1(Bytecode::PUT, cur, push_empty()));
            }
            // len8 at cur, data at cur+1..cur+1+len.
            subs.push(push_local_get(buf, s!("")));
            subs.push(push_local_get(cur, s!("")));
            subs.push(push_inst(Bytecode::BYTE));
            subs.push(push_single_p1(Bytecode::PUT, len, push_empty()));
            subs.push(push_local_get(buf, s!("")));
            subs.push(push_local_get(cur, s!("")));
            subs.push(push_num(1));
            subs.push(push_inst(Bytecode::ADD));
            subs.push(push_local_get(len, s!("")));
            subs.push(push_inst(Bytecode::CUT));
            subs.push(push_single(Bytecode::CBYTES, push_empty()));
        }
        // Drop the duplicated receiver (ROLL 1 moves the element below the
        // top to the top: [recv, data] -> [data, recv]; POP drops it). The
        // fragment leaves the field value — the trailing POP is statement
        // shaped, so the wrapper declares the honest stack effect.
        subs.push(Box::new(IRNodeParam1 {
            hrtv: true,
            inst: Bytecode::ROLL,
            para: 1,
            text: s!(""),
        }));
        subs.push(push_inst_noret(Bytecode::POP));
        let node = Box::new(Self::build_irlist(subs)?);
        Ok(Box::new(IRNodeTyped {
            hrtv: true,
            node,
            l1: crate::ir::L1Ty::Scalar(ValueTy::Bytes),
        }))
    }

    /// Field assignment (§3.5/§8.10/C1): plain `p.x = v` patches the slot's
    /// own buffer (`GET; PU8 ost; *v*; BUFSET; PUT`, exact-width by D3);
    /// varlen fields rebuild the whole buffer; compound `p.x += v` follows
    /// D-S16 (RHS first) with the D-S17 read in place.
    fn assign_field(
        &mut self,
        field: IRNodeFieldRead,
        value: Box<dyn IRNode>,
        op: Token,
    ) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        // Exact-width check (D3, §3.5): a known RHS must be exactly the
        // field's type. Unknown/Dynamic RHS stays a runtime matter in M2
        // (the L1 sideband does not model every producer; M3's pinned layer
        // owns the full contract).
        let value_l1 = self.l1_of(value.as_ref());
        let field_l1 = field.l1.clone();
        if op == Token::Keyword(KwTy::Assign)
            && value_l1.is_known()
            && !value_l1.exact_eq(&field_l1)
        {
            return Err(self.err_here(format!(
                "field write must match the field's type exactly (plan §3.5/D3): the field \
                 is '{}' but the value is '{}'; hint: write the literal in the field's width \
                 (e.g. 9{}) or cast with `as {}`",
                l1_desc(&field_l1),
                l1_desc(&value_l1),
                width_hint(&field_l1),
                l1_desc(&field_l1)
            )));
        }
        // Reference-form direct field write (`q.x = v` / `q.x += v`) and
        // nested value-form field write inside a ref (`q.a.x = v` / `q.a.x += v`).
        match field.base_kind {
            crate::ir::FieldBaseKind::RefItem(idx) => {
                let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
                if op == Token::Keyword(KwTy::Assign) {
                    // `GET q; PU8 i; *v*; ITEMSET; POP` (§8.10).
                    subs.push(field.base);
                    subs.push(push_num(idx as u128));
                    subs.push(value);
                    subs.push(push_inst(ITEMSET));
                    subs.push(push_inst_noret(POP));
                    return Ok(Box::new(Self::build_irlist(subs)?));
                }
                let inst = match op {
                    Token::Keyword(KwTy::AsgAdd) => ADD,
                    Token::Keyword(KwTy::AsgSub) => SUB,
                    Token::Keyword(KwTy::AsgMul) => MUL,
                    Token::Keyword(KwTy::AsgDiv) => DIV,
                    _ => return errf!("assign statement format invalid"),
                };
                match field.leaf {
                    ValueTy::Bool | ValueTy::Address | ValueTy::Bytes => {
                        return errf!(
                            "compound assignment needs a uint field: '{}' fields have no \
                             arithmetic (plan §3.8/D4)",
                            field.leaf.name()
                        );
                    }
                    _ => {}
                }
                if let Some(vsrc) = value_l1.scalar()
                    && vsrc.is_uint()
                {
                    let fw = uint_rank(field.leaf);
                    let vw = uint_rank(vsrc);
                    if fw == 0 || vw == 0 || fw.max(vw) != fw {
                        return Err(self.err_here(format!(
                            "compound field write must keep the field's exact width (plan \
                             §3.5/D3-D4): {} {}= {} widens to {}, which is not {}",
                            l1_desc(&field_l1),
                            assign_symbol_text(inst),
                            vsrc.name(),
                            widest(uint_rank(field.leaf), uint_rank(vsrc))
                                .map(|r| rank_ty(r).name())
                                .unwrap_or("?"),
                            field.leaf.name()
                        )));
                    }
                }
                // D-S16 order: `*v*; GET q; PU8 i; DUPN 2; ITEMGET; ROLL 3; op; ITEMSET; POP`
                subs.push(value);
                subs.push(field.base);
                subs.push(push_num(idx as u128));
                subs.push(Box::new(IRNodeParam1 {
                    hrtv: true,
                    inst: DUPN,
                    para: 2,
                    text: s!(""),
                }));
                subs.push(push_inst(ITEMGET));
                subs.push(Box::new(IRNodeParam1 {
                    hrtv: true,
                    inst: ROLL,
                    para: 3,
                    text: s!(""),
                }));
                subs.push(push_inst(inst));
                subs.push(push_inst(ITEMSET));
                subs.push(push_inst_noret(POP));
                return Ok(Box::new(Self::build_irlist(subs)?));
            }
            crate::ir::FieldBaseKind::RefNested { ref_idx } => {
                let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
                if op == Token::Keyword(KwTy::Assign) {
                    // `q; PU8 ref_idx; DUPN 2; ITEMGET; PU8 off; *v*; BUFSET; ITEMSET; POP`
                    subs.push(field.base);
                    subs.push(push_num(ref_idx as u128));
                    subs.push(Box::new(IRNodeParam1 {
                        hrtv: true,
                        inst: DUPN,
                        para: 2,
                        text: s!(""),
                    }));
                    subs.push(push_inst(ITEMGET));
                    subs.push(push_num(field.off as u128));
                    subs.push(value);
                    subs.push(push_inst(BUFSET));
                    subs.push(push_inst(ITEMSET));
                    subs.push(push_inst_noret(POP));
                    return Ok(Box::new(Self::build_irlist(subs)?));
                }
                let inst = match op {
                    Token::Keyword(KwTy::AsgAdd) => ADD,
                    Token::Keyword(KwTy::AsgSub) => SUB,
                    Token::Keyword(KwTy::AsgMul) => MUL,
                    Token::Keyword(KwTy::AsgDiv) => DIV,
                    _ => return errf!("assign statement format invalid"),
                };
                match field.leaf {
                    ValueTy::Bool | ValueTy::Address | ValueTy::Bytes => {
                        return errf!(
                            "compound assignment needs a uint field: '{}' fields have no \
                             arithmetic (plan §3.8/D4)",
                            field.leaf.name()
                        );
                    }
                    _ => {}
                }
                if let Some(vsrc) = value_l1.scalar()
                    && vsrc.is_uint()
                {
                    let fw = uint_rank(field.leaf);
                    let vw = uint_rank(vsrc);
                    if fw == 0 || vw == 0 || fw.max(vw) != fw {
                        return Err(self.err_here(format!(
                            "compound field write must keep the field's exact width (plan \
                             §3.5/D3-D4): {} {}= {} widens to {}, which is not {}",
                            l1_desc(&field_l1),
                            assign_symbol_text(inst),
                            vsrc.name(),
                            widest(uint_rank(field.leaf), uint_rank(vsrc))
                                .map(|r| rank_ty(r).name())
                                .unwrap_or("?"),
                            field.leaf.name()
                        )));
                    }
                }
                // `[v, q, ref_idx, buf, off, leaf] ROLL 5 -> [q, ref_idx, buf, off, leaf, v]`
                subs.push(value);
                subs.push(field.base);
                subs.push(push_num(ref_idx as u128));
                subs.push(Box::new(IRNodeParam1 {
                    hrtv: true,
                    inst: DUPN,
                    para: 2,
                    text: s!(""),
                }));
                subs.push(push_inst(ITEMGET));
                subs.push(push_num(field.off as u128));
                subs.push(Box::new(IRNodeParam1 {
                    hrtv: true,
                    inst: DUPN,
                    para: 2,
                    text: s!(""),
                }));
                match field.leaf {
                    ValueTy::U8 => subs.push(push_inst(BYTE)),
                    _ => {
                        subs.push(push_num(field.len as u128));
                        subs.push(push_inst(CUT));
                        if field.leaf != ValueTy::Bool {
                            subs.push(cast_inst_node(field.leaf));
                        }
                    }
                }
                subs.push(Box::new(IRNodeParam1 {
                    hrtv: true,
                    inst: ROLL,
                    para: 5,
                    text: s!(""),
                }));
                subs.push(push_inst(inst));
                subs.push(push_inst(BUFSET));
                subs.push(push_inst(ITEMSET));
                subs.push(push_inst_noret(POP));
                return Ok(Box::new(Self::build_irlist(subs)?));
            }
            crate::ir::FieldBaseKind::ItemGet => {
                // D-S10 value-item container patch (`coll[i].x = v` / `+=`):
                // `DUPN 2` keeps `coll` and `i` single-evaluated.
                let Some((coll, idx)) = Self::assign_item_target(field.base.as_ref()) else {
                    return errf!("field assignment needs a variable or container item receiver");
                };
                if op == Token::Keyword(KwTy::Assign) {
                    if field.is_var {
                        let tmp_coll = self.alloc_temp_slot()?;
                        let tmp_idx = self.alloc_temp_slot()?;
                        let tmp_buf = self.alloc_temp_slot()?;
                        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
                        subs.push(coll);
                        subs.push(push_single_p1(PUT, tmp_coll, push_empty()));
                        subs.push(idx);
                        subs.push(push_single_p1(PUT, tmp_idx, push_empty()));
                        subs.push(push_local_get(tmp_coll, s!("")));
                        subs.push(push_local_get(tmp_idx, s!("")));
                        subs.push(push_inst(ITEMGET));
                        subs.push(push_single_p1(PUT, tmp_buf, push_empty()));
                        let var_index = field.off as usize;
                        let mut slot_field = field;
                        slot_field.base = push_local_get(tmp_buf, s!(""));
                        slot_field.base_kind = crate::ir::FieldBaseKind::Slot(tmp_buf);
                        subs.push(self.build_var_field_write(slot_field, value, var_index)?);
                        subs.push(push_local_get(tmp_coll, s!("")));
                        subs.push(push_local_get(tmp_idx, s!("")));
                        subs.push(push_local_get(tmp_buf, s!("")));
                        subs.push(push_inst(ITEMSET));
                        subs.push(push_inst_noret(POP));
                        return Ok(Box::new(Self::build_irlist(subs)?));
                    }
                    let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
                    subs.push(coll);
                    subs.push(idx);
                    subs.push(Box::new(IRNodeParam1 {
                        hrtv: true,
                        inst: DUPN,
                        para: 2,
                        text: s!(""),
                    }));
                    subs.push(push_inst(ITEMGET));
                    subs.push(push_num(field.off as u128));
                    subs.push(value);
                    subs.push(push_inst(BUFSET));
                    subs.push(push_inst(ITEMSET));
                    subs.push(push_inst_noret(POP));
                    return Ok(Box::new(Self::build_irlist(subs)?));
                }
                let inst = match op {
                    Token::Keyword(KwTy::AsgAdd) => ADD,
                    Token::Keyword(KwTy::AsgSub) => SUB,
                    Token::Keyword(KwTy::AsgMul) => MUL,
                    Token::Keyword(KwTy::AsgDiv) => DIV,
                    _ => return errf!("assign statement format invalid"),
                };
                if field.is_var {
                    return errf!(
                        "compound assignment on a variable-length (`bytes`) struct field is \
                         not a numeric operation (plan §3.8)"
                    );
                }
                match field.leaf {
                    ValueTy::Bool | ValueTy::Address | ValueTy::Bytes => {
                        return errf!(
                            "compound assignment needs a uint field: '{}' fields have no \
                             arithmetic (plan §3.8/D4)",
                            field.leaf.name()
                        );
                    }
                    _ => {}
                }
                if let Some(vsrc) = value_l1.scalar()
                    && vsrc.is_uint()
                {
                    let fw = uint_rank(field.leaf);
                    let vw = uint_rank(vsrc);
                    if fw == 0 || vw == 0 || fw.max(vw) != fw {
                        return Err(self.err_here(format!(
                            "compound field write must keep the field's exact width (plan \
                             §3.5/D3-D4): {} {}= {} widens to {}, which is not {}",
                            l1_desc(&field_l1),
                            assign_symbol_text(inst),
                            vsrc.name(),
                            widest(uint_rank(field.leaf), uint_rank(vsrc))
                                .map(|r| rank_ty(r).name())
                                .unwrap_or("?"),
                            field.leaf.name()
                        )));
                    }
                }
                let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
                subs.push(value);
                subs.push(coll);
                subs.push(idx);
                subs.push(Box::new(IRNodeParam1 {
                    hrtv: true,
                    inst: DUPN,
                    para: 2,
                    text: s!(""),
                }));
                subs.push(push_inst(ITEMGET));
                subs.push(push_num(field.off as u128));
                subs.push(Box::new(IRNodeParam1 {
                    hrtv: true,
                    inst: DUPN,
                    para: 2,
                    text: s!(""),
                }));
                match field.leaf {
                    ValueTy::U8 => subs.push(push_inst(BYTE)),
                    _ => {
                        subs.push(push_num(field.len as u128));
                        subs.push(push_inst(CUT));
                        if field.leaf != ValueTy::Bool {
                            subs.push(cast_inst_node(field.leaf));
                        }
                    }
                }
                subs.push(Box::new(IRNodeParam1 {
                    hrtv: true,
                    inst: ROLL,
                    para: 5,
                    text: s!(""),
                }));
                subs.push(push_inst(inst));
                subs.push(push_inst(BUFSET));
                subs.push(push_inst(ITEMSET));
                subs.push(push_inst_noret(POP));
                return Ok(Box::new(Self::build_irlist(subs)?));
            }
            crate::ir::FieldBaseKind::Slot(_) => {}
            _ => {
                return errf!(
                    "field assignment needs a variable receiver: a temporary struct value has \
                     no storage to write back into (plan §8.10 — assign through a `var` slot)"
                );
            }
        }
        let crate::ir::FieldBaseKind::Slot(slot) = field.base_kind else {
            unreachable!()
        };
        let get = || push_local_get(slot, s!(""));
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        if op == Token::Keyword(KwTy::Assign) {
            if field.is_var {
                // Whole-buffer rebuild (§8.10 value-form varlen field write): walk to the
                // frame, keep the suffix, splice `prefix ++ len8(v) ++ v ++
                // suffix`. The VM has no dynamic right-drop, so the suffix is
                // an explicit CUT with a computed length (bytes above the
                // plan's ~12+v sketch — recorded in the journal). The read
                // carries `off` = var_index, `len` = fixed head width.
                let var_index = field.off as usize;
                return self.build_var_field_write(field, value, var_index);
            }
            // Fixed leaf patch: `GET p; PU8 ost; *v*; BUFSET; PUT p` (§8.10;
            // BUFSET's built-in extract_bytes makes a separate CBYTES
            // redundant).
            subs.push(get());
            subs.push(push_num(field.off as u128));
            subs.push(value);
            subs.push(push_inst(BUFSET));
            subs.push(push_single_p1(PUT, slot, push_empty()));
            return Ok(Box::new(Self::build_irlist(subs)?));
        }
        // Compound `p.x += v` (D-S16: RHS first; C1 exact result width).
        let inst = match op {
            Token::Keyword(KwTy::AsgAdd) => ADD,
            Token::Keyword(KwTy::AsgSub) => SUB,
            Token::Keyword(KwTy::AsgMul) => MUL,
            Token::Keyword(KwTy::AsgDiv) => DIV,
            _ => return errf!("assign statement format invalid"),
        };
        if field.is_var {
            return errf!(
                "compound assignment on a variable-length (`bytes`) struct field is not a \\
                 numeric operation: `+=` on bytes has no arithmetic meaning (plan §3.8 — \\
                 concat is `++` on `(t.name as bytes)` after a whole-buffer rebuild)"
            );
        }
        match field.leaf {
            ValueTy::Bool | ValueTy::Address | ValueTy::Bytes => {
                return errf!(
                    "compound assignment needs a uint field: '{}' fields have no arithmetic \\
                     (plan §3.8/D4)",
                    field.leaf.name()
                );
            }
            _ => {}
        }
        // D3/D4: the result width must be exactly the field width —
        // `max(field, value)` for uints. `p.x += 5` on u64 passes;
        // `p.x += 1u128` fails (u128 ≠ u64).
        if let Some(vsrc) = value_l1.scalar()
            && vsrc.is_uint()
        {
            let fw = uint_rank(field.leaf);
            let vw = uint_rank(vsrc);
            if fw == 0 || vw == 0 || fw.max(vw) != fw {
                return Err(self.err_here(format!(
                    "compound field write must keep the field's exact width (plan §3.5/D3-D4): \\
                     {} {}= {} widens to {}, which is not {}",
                    l1_desc(&field_l1),
                    assign_symbol_text(inst),
                    vsrc.name(),
                    widest(uint_rank(field.leaf), uint_rank(vsrc))
                        .map(|r| rank_ty(r).name())
                        .unwrap_or("?"),
                    field.leaf.name()
                )));
            }
        }
        subs.push(value);
        subs.push(get());
        subs.push(push_num(field.off as u128));
        // DUPN 2 duplicates [p, ost] for the read.
        subs.push(Box::new(IRNodeParam1 {
            hrtv: true,
            inst: DUPN,
            para: 2,
            text: s!(""),
        }));
        // D-S17 read in place.
        match field.leaf {
            ValueTy::U8 => {
                subs.push(push_inst(BYTE));
            }
            _ => {
                subs.push(push_num(field.len as u128));
                subs.push(push_inst(CUT));
                if field.leaf != ValueTy::Bool {
                    subs.push(cast_inst_node(field.leaf));
                }
            }
        }
        // ROLL 3 moves the RHS to the top: [.., field, v].
        subs.push(Box::new(IRNodeParam1 {
            hrtv: true,
            inst: ROLL,
            para: 3,
            text: s!(""),
        }));
        subs.push(push_inst(inst));
        subs.push(push_inst(BUFSET));
        subs.push(push_single_p1(PUT, slot, push_empty()));
        Ok(Box::new(Self::build_irlist(subs)?))
    }

    /// Varlen field write — whole-buffer rebuild (§8.10 value-form varlen field write).
    /// `var_index` counts the variable fields before this one (the read
    /// stored it in `off`). Temp slots: cursor / old length / suffix length.
    fn build_var_field_write(
        &mut self,
        field: IRNodeFieldRead,
        value: Box<dyn IRNode>,
        var_index: usize,
    ) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        let crate::ir::FieldBaseKind::Slot(slot) = field.base_kind else {
            return errf!("field assignment needs a variable receiver");
        };
        // Exact-width check: a bytes field takes known bytes values (D3).
        let value_l1 = self.l1_of(value.as_ref());
        if let Some(src) = value_l1.scalar()
            && src != ValueTy::Bytes
        {
            return Err(self.err_here(format!(
                "field write must match the field's type exactly (plan §3.5/D3): the field is \\
                 bytes but the value is {}",
                src.name()
            )));
        }
        let head = field.len as u128;
        let cur = self.alloc_temp_slot()?;
        let wlen = self.alloc_temp_slot()?;
        let oldlen = self.alloc_temp_slot()?;
        let slen = self.alloc_temp_slot()?;
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        // Cursor: static head + the prefix walk over preceding var frames
        // (`cur += 1 + len8` — the len8 byte itself counts, same law as the
        // decode walk and the read walk). Single U8 cursor domain
        // (CHANGES C1/D2-a): the slot value satisfies the ≤255 total
        // invariant, so the walk arithmetic stays in U8.
        subs.push(push_num(head));
        subs.push(push_single_p1(PUT, cur, push_empty()));
        for _ in 0..var_index {
            subs.push(push_local_get(slot, s!("")));
            subs.push(push_local_get(cur, s!("")));
            subs.push(push_inst(BYTE));
            subs.push(push_single_p1(PUT, wlen, push_empty()));
            subs.push(push_local_get(cur, s!("")));
            subs.push(push_num(1));
            subs.push(push_inst(ADD));
            subs.push(push_local_get(wlen, s!("")));
            subs.push(push_inst(ADD));
            subs.push(push_single_p1(PUT, cur, push_empty()));
        }
        // Old frame length (the suffix starts after it).
        subs.push(push_local_get(slot, s!("")));
        subs.push(push_local_get(cur, s!("")));
        subs.push(push_inst(BYTE));
        subs.push(push_single_p1(PUT, oldlen, push_empty()));
        // Suffix length s = SIZE - (cur + 1 + oldlen).
        subs.push(push_local_get(slot, s!("")));
        subs.push(push_single(SIZE, push_empty()));
        subs.push(push_local_get(cur, s!("")));
        subs.push(push_num(1));
        subs.push(push_inst(ADD));
        subs.push(push_local_get(oldlen, s!("")));
        subs.push(push_inst(ADD));
        subs.push(push_inst(SUB));
        subs.push(push_single_p1(PUT, slen, push_empty()));
        // New frame: len8(v) ++ v.
        subs.push(value);
        subs.push(push_inst(DUP));
        subs.push(push_single(SIZE, push_empty()));
        subs.push(push_single(CU8, push_empty()));
        subs.push(push_inst(SWAP));
        subs.push(push_inst(CAT));
        // Suffix: slot[cur+1+oldlen ..] (explicit-length CUT).
        subs.push(push_local_get(slot, s!("")));
        subs.push(push_local_get(cur, s!("")));
        subs.push(push_num(1));
        subs.push(push_inst(ADD));
        subs.push(push_local_get(oldlen, s!("")));
        subs.push(push_inst(ADD));
        subs.push(push_local_get(slen, s!("")));
        subs.push(push_inst(CUT));
        subs.push(push_inst(CAT));
        // Prefix: slot[0..cur]; assemble prefix ++ (frame ++ suffix).
        subs.push(push_local_get(slot, s!("")));
        subs.push(push_num(0));
        subs.push(push_local_get(cur, s!("")));
        subs.push(push_inst(CUT));
        subs.push(Box::new(IRNodeParam1 {
            hrtv: true,
            inst: ROLL,
            para: 1,
            text: s!(""),
        }));
        subs.push(push_inst(CAT));
        subs.push(push_single_p1(PUT, slot, push_empty()));
        Ok(Box::new(Self::build_irlist(subs)?))
    }

    /// `b as Point` / cross-name re-decode (§8.4/D-S15/D-S14): the source
    /// guard (`DUP; TIS Bytes; AST`) unless the source is already known
    /// bytes/struct, then the fixed total-length assert and the eager
    /// address-field checks — or the varlen frame walk (len8 readable, no
    /// overrun, strict total consumption). Same-name source: identity (0
    /// instructions, S6).
    /// Freeze a reference-form struct (`ref T`) into its value-form framed
    /// bytes (`q as bytes` / `q as T`, plan §3.7/§8.10/R4).
    /// - Fixed-width structs (including nested fixed structs like `ref Rect`):
    ///   2-instruction fast path `src; ITEMCAT`.
    /// - Varlen structs: fixed fields first (V1 layout), then each `bytes`
    ///   field framed as `len8 ++ data` (D-S18 with `CU8` >255 guard), then
    ///   `PU8 N; PACKLIST; ITEMCAT`.
    fn build_ref_freeze(
        &mut self,
        src: Box<dyn IRNode>,
        schema: &StructSchema,
    ) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        if schema.is_fixed() {
            return Ok(push_single(ITEMCAT, src));
        }
        let tmp = self.alloc_temp_slot()?;
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        subs.push(src);
        subs.push(push_single_p1(PUT, tmp, push_empty()));
        let mut parts = 0usize;
        // Fixed fields first (V1 layout law).
        for (idx, f) in schema.fields.iter().enumerate() {
            if !matches!(f.ty, crate::ir::StructFieldTy::Scalar(ValueTy::Bytes)) {
                subs.push(push_local_get(tmp, s!("")));
                subs.push(push_num(idx as u128));
                subs.push(push_inst(ITEMGET));
                parts += 1;
            }
        }
        // Varlen `bytes` fields framed as `len8 ++ data` (D-S18).
        for (idx, f) in schema.fields.iter().enumerate() {
            if matches!(f.ty, crate::ir::StructFieldTy::Scalar(ValueTy::Bytes)) {
                subs.push(push_local_get(tmp, s!("")));
                subs.push(push_num(idx as u128));
                subs.push(push_inst(ITEMGET));
                subs.push(push_inst(DUP));
                subs.push(push_single(SIZE, push_empty()));
                subs.push(push_single(CU8, push_empty()));
                subs.push(push_inst(SWAP));
                subs.push(push_inst(CAT));
                parts += 1;
            }
        }
        if parts > 1 {
            subs.push(push_num(parts as u128));
            subs.push(push_inst(PACKLIST));
            subs.push(push_inst(ITEMCAT));
        }
        // Assembly-protocol guard (CHANGES C1): the frozen value-form total
        // must be <= 255 — an oversized ref struct is "constructible, not
        // freezable" (plan §8.5/C1). Level policy per the C4 three-round
        // registration table (row B2 — see the construction twin above):
        // L2+ inserts, L0/L1 skip (the freeze conversion itself stays — it
        // is the semantics the user asked for, not a guard). Loud failure
        // in the `Error::fault` family via `AST`.
        if self.structs.guard_level.b2_assembly() {
            subs.push(push_inst(DUP));
            subs.push(push_single(SIZE, push_empty()));
            subs.push(push_num(255));
            subs.push(le_node());
            subs.push(push_single_noret(AST, push_empty()));
        }
        Ok(Box::new(Self::build_irlist(subs)?))
    }

    /// Append reference-form decode guard instructions onto `subs`, assuming
    /// the candidate value is on top of stack; leaves the validated value on
    /// top of stack (plan §8.4). `strength` is the registration-table row A
    /// ladder (CHANGES C4): `Skeleton` (L1) keeps only the structural count
    /// and frame checks (`TLIST` + `LENGTH == N`, no field-level semantics);
    /// `Full` (L2+) adds per-field `TIS`/nested value decodes with address
    /// eager CTO and bool normalization.
    fn append_ref_decode_guard_steps(
        &self,
        schema: &StructSchema,
        subs: &mut Vec<Box<dyn IRNode>>,
        strength: AsDecodeStrength,
    ) {
        use Bytecode::*;
        // 1. Must be a list (blocks maps and scalars, DN8/DN11/R7).
        subs.push(push_inst(DUP));
        subs.push(push_single(TLIST, push_empty()));
        subs.push(push_single_noret(AST, push_empty()));
        // 2. Exact field count (DN9).
        subs.push(push_inst(DUP));
        subs.push(push_single(LENGTH, push_empty()));
        subs.push(push_num(schema.fields.len() as u128));
        subs.push(eq_node());
        subs.push(push_single_noret(AST, push_empty()));
        // 3. Per-field runtime type / nested value-form checks (DN10) —
        // full strength only (registration row A: the L1 skeleton carries
        // no field-level semantics).
        if strength != AsDecodeStrength::Full {
            return;
        }
        for (idx, f) in schema.fields.iter().enumerate() {
            subs.push(push_inst(DUP));
            subs.push(push_num(idx as u128));
            subs.push(push_inst(ITEMGET));
            match &f.ty {
                crate::ir::StructFieldTy::Scalar(vt) => {
                    subs.push(push_single_p1_hr(true, TIS, *vt as u8, push_empty()));
                    subs.push(push_single_noret(AST, push_empty()));
                }
                crate::ir::StructFieldTy::Nested(_) => {
                    // Nested value-form struct is a fixed-width Bytes item:
                    // TIS Bytes + SIZE == W + eager address CTO, then POP.
                    subs.push(push_inst(DUP));
                    subs.push(push_single_p1_hr(
                        true,
                        TIS,
                        ValueTy::Bytes as u8,
                        push_empty(),
                    ));
                    subs.push(push_single_noret(AST, push_empty()));
                    if let Some(nested) = schema.nested_field(&f.name) {
                        if let StructLayout::Fixed { size, leaves } = &nested.schema.layout {
                            subs.push(push_inst(DUP));
                            subs.push(push_single(SIZE, push_empty()));
                            subs.push(push_num(*size as u128));
                            subs.push(eq_node());
                            subs.push(push_single_noret(AST, push_empty()));
                            for leaf in leaves.iter().filter(|l| l.ty == ValueTy::Address) {
                                subs.push(push_inst(DUP));
                                subs.push(push_num(leaf.offset as u128));
                                subs.push(push_num(leaf.size as u128));
                                subs.push(push_inst(CUT));
                                subs.push(push_single_p1_hr(
                                    true,
                                    CTO,
                                    ValueTy::Address as u8,
                                    push_empty(),
                                ));
                                subs.push(push_inst_noret(POP));
                            }
                            // C5-4 bool normalization (registration rows
                            // A/C⑤, L2+ full strength): nested bool leaves
                            // at their nested-relative offsets. Nesting law
                            // D-S7 keeps nested schemas fixed-width, so the
                            // Fixed arm covers every legal nested schema.
                            Self::append_bool_norm_steps(&nested.schema.layout, subs);
                        }
                    }
                    subs.push(push_inst_noret(POP));
                }
            }
        }
    }

    /// `l as ref Point` (plan §3.7/§8.4/R7): same-name `ref Point` is a
    /// zero-instruction identity; value-form struct is rejected; any other
    /// source runs the full reference decode guard.
    fn build_ref_struct_decode(
        &mut self,
        left: Box<dyn IRNode>,
        schema: std::rc::Rc<StructSchema>,
        src_l1: &crate::ir::L1Ty,
    ) -> Ret<Box<dyn IRNode>> {
        if let crate::ir::L1Ty::RefStruct(src) = src_l1
            && src.name == schema.name
        {
            return Ok(left);
        }
        if let crate::ir::L1Ty::Struct(src) = src_l1 {
            return Err(self.err_here(format!(
                "cannot decode value-form struct '{}' directly as `ref {}`: a value-form \
                 struct is `bytes`, not a `list` (plan §3.7)",
                src.name, schema.name
            )));
        }
        // Registration row A (CHANGES C4): L0 = zero-instruction retype;
        // L1 = structural skeleton (TLIST + LENGTH only); L2+ = full
        // strength. Same-name identity above stays at every level (S6 pin).
        let strength = self.structs.guard_level.as_decode();
        if strength == AsDecodeStrength::Retype {
            return Ok(Box::new(IRNodeTyped {
                hrtv: true,
                node: left,
                l1: crate::ir::L1Ty::RefStruct(schema),
            }));
        }
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        subs.push(left);
        self.append_ref_decode_guard_steps(&schema, &mut subs, strength);
        let body = Box::new(Self::build_irlist(subs)?);
        Ok(Box::new(IRNodeTyped {
            hrtv: true,
            node: body,
            l1: crate::ir::L1Ty::RefStruct(schema),
        }))
    }

    fn build_struct_conversion(
        &mut self,
        left: Box<dyn IRNode>,
        schema: std::rc::Rc<StructSchema>,
        src_l1: &crate::ir::L1Ty,
    ) -> Ret<(Box<dyn IRNode>, crate::ir::L1Ty)> {
        use Bytecode::*;
        // Same nominal name, same form: identity re-attach, zero bytes (S6).
        if let crate::ir::L1Ty::Struct(src) = src_l1
            && src.name == schema.name
        {
            return Ok((left, crate::ir::L1Ty::Struct(schema)));
        }
        // `q as Point` on a reference-form struct freezes it to the value form (R4).
        if let crate::ir::L1Ty::RefStruct(src) = src_l1 {
            if src.name != schema.name {
                return Err(self.err_here(format!(
                    "cannot freeze 'ref {}' directly as '{}': nominal struct mismatch \
                     (plan §3.7/P4 — freeze with `q as bytes` first if reinterpreting)",
                    src.name, schema.name
                )));
            }
            let frozen = self.build_ref_freeze(left, &schema)?;
            let l1 = crate::ir::L1Ty::Struct(schema);
            return Ok((
                Box::new(IRNodeTyped {
                    hrtv: true,
                    node: frozen,
                    l1: l1.clone(),
                }),
                l1,
            ));
        }
        // Registration row A (CHANGES C4, plan §2.4): the decode strength is
        // level policy — L0 retypes with ZERO instructions, L1 takes the
        // structural skeleton, L2+ the full §8.4 sequence. The same-name
        // identity above stays at every level (S6 pin: decoding a value the
        // sideband already proves exact is a compile-time-proven identity —
        // MIN criterion ③; the policy boundary bits are the entry/exit
        // positions, never the user-syntax `as`).
        let strength = self.structs.guard_level.as_decode();
        if strength == AsDecodeStrength::Retype {
            let l1 = crate::ir::L1Ty::Struct(schema);
            return Ok((
                Box::new(IRNodeTyped {
                    hrtv: true,
                    node: left,
                    l1: l1.clone(),
                }),
                l1,
            ));
        }
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        subs.push(left);
        // D-S15 source guard: a non-known-Bytes source may hold a U128/Nil
        // that would satisfy a width check; assert the type first.
        let bytes_known = matches!(
            src_l1,
            crate::ir::L1Ty::Scalar(ValueTy::Bytes) | crate::ir::L1Ty::Struct(_)
        );
        if !bytes_known {
            subs.push(push_inst(DUP));
            subs.push(push_single_p1_hr(
                true,
                TIS,
                ValueTy::Bytes as u8,
                push_empty(),
            ));
            subs.push(push_single_noret(AST, push_empty()));
        }
        self.append_value_decode_guard_steps(&schema, &mut subs, strength)?;
        let node = Box::new(Self::build_irlist(subs)?);
        let l1 = crate::ir::L1Ty::Struct(schema);
        Ok((
            Box::new(IRNodeTyped {
                hrtv: true,
                node,
                l1: l1.clone(),
            }),
            l1,
        ))
    }

    /// C5-4 bool normalization steps (registration rows A/C⑤ — L2+ full
    /// strength): every bool leaf must carry the canonical byte 0x00/0x01;
    /// any other encoding fails loudly (`AST`) at the decode boundary
    /// (v5.0 §8.4 — closes the asymmetry with the construction side, which
    /// already normalizes via `encode_canonical_bool_byte`). The leaf list
    /// is flattened (S8), so nested bools are covered at their absolute
    /// offsets; nesting law D-S7 keeps nested schemas fixed-width. Operates
    /// on a copy of the value on top of the stack (DUP-led), so it composes
    /// with the frame checks in either decode family.
    fn append_bool_norm_steps(layout: &StructLayout, subs: &mut Vec<Box<dyn IRNode>>) {
        use Bytecode::*;
        let bool_leaves = match layout {
            StructLayout::Fixed { leaves, .. } | StructLayout::Varlen { leaves, .. } => leaves,
        };
        for leaf in bool_leaves.iter().filter(|l| l.ty == ValueTy::Bool) {
            subs.push(push_inst(DUP));
            subs.push(push_num(leaf.offset as u128));
            subs.push(push_num(leaf.size as u128));
            subs.push(push_inst(CUT));
            subs.push(push_num(0));
            subs.push(push_inst(BYTE));
            subs.push(push_num(1));
            subs.push(le_node());
            subs.push(push_single_noret(AST, push_empty()));
        }
    }

    /// Shared value-form decode guard steps (§8.4) — the layout half of the
    /// decode families, verbatim from the historical `build_struct_conversion`
    /// body. Consumed by the A-family `as` decode, the armed exit guard and
    /// the container element walk; `strength` is the registration-table row
    /// A ladder (CHANGES C4): `Skeleton` emits the frame checks only (fixed
    /// `SIZE == W`; varlen head presence + total <= 255 + frame walk +
    /// strict total consumption), `Full` adds the address eager CTOs and
    /// the bool normalization. Assumes the candidate value on top of the
    /// stack; leaves it there.
    fn append_value_decode_guard_steps(
        &mut self,
        schema: &StructSchema,
        subs: &mut Vec<Box<dyn IRNode>>,
        strength: AsDecodeStrength,
    ) -> Ret<()> {
        use Bytecode::*;
        match &schema.layout {
            StructLayout::Fixed { size, leaves } => {
                // Total length assert: `DUP; SIZE; <W>; EQ; AST` (W via
                // push_num: PU8 when ≤255, auto PU16 above — plan §8.10 note).
                subs.push(push_inst(DUP));
                subs.push(push_single(SIZE, push_empty()));
                subs.push(push_num(*size as u128));
                subs.push(eq_node());
                subs.push(push_single_noret(AST, push_empty()));
                // Eager address-field version checks (§9.6=A) + bool
                // normalization (C5-4): field-level SEMANTICS — full
                // strength only (registration row A: the L1 skeleton keeps
                // the frame checks and defers address validation to the
                // field-read cast; bool reads as non-zero-is-true).
                if strength == AsDecodeStrength::Full {
                    for leaf in leaves.iter().filter(|l| l.ty == ValueTy::Address) {
                        subs.push(push_inst(DUP));
                        subs.push(push_num(leaf.offset as u128));
                        subs.push(push_num(leaf.size as u128));
                        subs.push(push_inst(CUT));
                        subs.push(push_single_p1_hr(
                            true,
                            CTO,
                            ValueTy::Address as u8,
                            push_empty(),
                        ));
                        subs.push(push_inst_noret(POP));
                    }
                    Self::append_bool_norm_steps(&schema.layout, subs);
                }
            }
            StructLayout::Varlen { head, leaves, vars } => {
                // Frame walk (D-S14/D-S18): cursor in a temp slot; per frame:
                // readable len8 (cur < total), fitting data
                // (len < total - cur), strict total consumption at the end.
                //
                // CHANGES C1 (U8 single-width cursor domain): the comparisons
                // are shaped so NO intermediate can overflow U8 on hostile
                // input — every malformed frame fails as an `AST` decode
                // failure (plan §8.4), never an Arithmetic fault:
                //   - `cur < SIZE` (LT is a width-agnostic u128 compare)
                //     replaces `SIZE >= cur + 1`, whose `+1` overflowed U8 at
                //     cur == 255;
                //   - `flen < SIZE - cur` (SUB is safe under the walk
                //     invariant cur <= SIZE) replaces
                //     `SIZE >= cur + 1 + flen`, whose intermediate exceeded
                //     U8 on oversized len8 bytes;
                //   - the cursor advance runs only after the fit assert
                //     passed, so `cur + 1 + flen <= SIZE <= 255` holds then.
                let head = *head as u128;
                let buf = self.alloc_temp_slot()?;
                let cur = self.alloc_temp_slot()?;
                let flen = self.alloc_temp_slot()?;
                subs.push(push_inst(DUP));
                subs.push(push_single_p1(PUT, buf, push_empty()));
                // Fixed-head presence: total >= head. MIN R3 (CHANGES C12):
                // with no fixed-width prefix fields (head == 0) the assert is
                // a compile-time proven tautology (SIZE is unsigned) — never
                // emitted; head > 0 keeps the semantic check.
                if head > 0 {
                    subs.push(push_local_get(buf, s!("")));
                    subs.push(push_single(SIZE, push_empty()));
                    subs.push(push_num(head));
                    subs.push(ge_node());
                    subs.push(push_single_noret(AST, push_empty()));
                }
                // Total length <= 255 (CHANGES C1/D2-a, plan §8.4): at the
                // decode side this check is semantically required — it
                // rejects out-of-bound input and pins the value-form
                // invariant (MIN criterion ②, not a redundancy) — and it is
                // load-bearing for the U8 walk arithmetic below. The guard
                // sequence is shared with C3-R5 (rv64 entry decode) and
                // C5-4 (bool normalization) via `build_entry_decode_guard`;
                // any addition here must sync the rv64 side.
                subs.push(push_local_get(buf, s!("")));
                subs.push(push_single(SIZE, push_empty()));
                subs.push(push_num(255));
                subs.push(le_node());
                subs.push(push_single_noret(AST, push_empty()));
                // Single U8 cursor domain (CHANGES C1/D2-a).
                subs.push(push_num(head));
                subs.push(push_single_p1(PUT, cur, push_empty()));
                for _v in vars {
                    // len8 readable: cur < SIZE (no `+1` in the U8 domain).
                    subs.push(push_local_get(cur, s!("")));
                    subs.push(push_local_get(buf, s!("")));
                    subs.push(push_single(SIZE, push_empty()));
                    subs.push(lt_node());
                    subs.push(push_single_noret(AST, push_empty()));
                    // Read the length byte (cur < SIZE just asserted).
                    subs.push(push_local_get(buf, s!("")));
                    subs.push(push_local_get(cur, s!("")));
                    subs.push(push_inst(BYTE));
                    subs.push(push_single_p1(PUT, flen, push_empty()));
                    // Data fits: len < SIZE - cur (strict; the subtraction
                    // cannot underflow because the walk keeps cur <= SIZE).
                    subs.push(push_local_get(flen, s!("")));
                    subs.push(push_local_get(buf, s!("")));
                    subs.push(push_single(SIZE, push_empty()));
                    subs.push(push_local_get(cur, s!("")));
                    subs.push(push_inst(SUB));
                    subs.push(lt_node());
                    subs.push(push_single_noret(AST, push_empty()));
                    // Advance: cur += 1 + len (safe: the fit assert above
                    // proved cur + 1 + len <= SIZE <= 255).
                    subs.push(push_local_get(cur, s!("")));
                    subs.push(push_num(1));
                    subs.push(push_inst(ADD));
                    subs.push(push_local_get(flen, s!("")));
                    subs.push(push_inst(ADD));
                    subs.push(push_single_p1(PUT, cur, push_empty()));
                }
                // Strict total consumption: cur == SIZE.
                subs.push(push_local_get(buf, s!("")));
                subs.push(push_single(SIZE, push_empty()));
                subs.push(push_local_get(cur, s!("")));
                subs.push(eq_node());
                subs.push(push_single_noret(AST, push_empty()));
                // The result is the original buffer (the DUP'd copy was
                // stored; the walked value stays on the stack).
                if strength == AsDecodeStrength::Full {
                    for leaf in leaves.iter().filter(|l| l.ty == ValueTy::Address) {
                        subs.push(push_inst(DUP));
                        subs.push(push_num(leaf.offset as u128));
                        subs.push(push_num(leaf.size as u128));
                        subs.push(push_inst(CUT));
                        subs.push(push_single_p1_hr(
                            true,
                            CTO,
                            ValueTy::Address as u8,
                            push_empty(),
                        ));
                        subs.push(push_inst_noret(POP));
                    }
                    Self::append_bool_norm_steps(&schema.layout, subs);
                }
                let _ = buf;
            }
        }
        Ok(())
    }

    /// Framed entry decode guard for the struct parameter in slot `slot`
    /// (plan §8.5): `GET p; DUP; SIZE; <W>; EQ; AST` + eager address-field
    /// checks (`CUT 21; CTO Address; POP`), then the final `POP` — the
    /// value stays in its slot, the guard consumes its own GET. Wire
    /// arrival is already `Bytes` (cast_param at the boundary): no TIS.
    pub(super) fn build_entry_decode_guard(
        &mut self,
        slot: u8,
        schema: &StructSchema,
    ) -> Box<dyn IRNode> {
        use Bytecode::*;
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        let get = || push_local_get(slot, s!(""));
        match &schema.layout {
            StructLayout::Fixed { size, leaves } => {
                subs.push(get());
                subs.push(push_inst(DUP));
                subs.push(push_single(SIZE, push_empty()));
                subs.push(push_num(*size as u128));
                subs.push(eq_node());
                subs.push(push_single_noret(AST, push_empty()));
                for leaf in leaves.iter().filter(|l| l.ty == ValueTy::Address) {
                    subs.push(push_inst(DUP));
                    subs.push(push_num(leaf.offset as u128));
                    subs.push(push_num(leaf.size as u128));
                    subs.push(push_inst(CUT));
                    subs.push(push_single_p1_hr(
                        true,
                        CTO,
                        ValueTy::Address as u8,
                        push_empty(),
                    ));
                    subs.push(push_inst_noret(POP));
                }
                // C5-4 bool normalization (registration row C⑤, L2+): the
                // boundary entry runs at full strength whenever it runs at
                // all (the arming decision folded L0/L1 out upstream).
                Self::append_bool_norm_steps(&schema.layout, &mut subs);
                subs.push(push_inst_noret(POP));
            }
            StructLayout::Varlen { head, leaves, vars } => {
                // Same frame walk as the `as` decode (§8.4), over the slot
                // directly (stack-neutral: no leftover copy on the operand
                // stack). CHANGES C1 (U8 single-width cursor domain): the
                // comparisons are shaped so NO intermediate can overflow U8
                // on hostile wire input — every malformed frame fails as an
                // `AST` decode failure, never an Arithmetic fault (see the
                // `as`-decode twin above for the full per-check rationale).
                let head = *head as u128;
                let cur = self.alloc_temp_slot().expect("entry guard temp slot");
                let flen = self.alloc_temp_slot().expect("entry guard temp slot");
                // Fixed-head presence: total >= head. MIN R3 (CHANGES C12):
                // head == 0 (pure-varlen struct) makes this a compile-time
                // proven tautology (SIZE is unsigned) — never emitted; the
                // per-frame asserts below carry all the semantics.
                if head > 0 {
                    subs.push(get());
                    subs.push(push_single(SIZE, push_empty()));
                    subs.push(push_num(head));
                    subs.push(ge_node());
                    subs.push(push_single_noret(AST, push_empty()));
                }
                // Total length <= 255 (CHANGES C1/D2-a, plan §8.4):
                // semantically required at the decode side (MIN criterion ②,
                // not a redundancy) and load-bearing for the U8 walk
                // arithmetic below. Shared sequence: C3-R5 (rv64 entry
                // decode) and C5-4 (bool normalization) build on
                // `build_entry_decode_guard` — any addition must sync rv64.
                subs.push(get());
                subs.push(push_single(SIZE, push_empty()));
                subs.push(push_num(255));
                subs.push(le_node());
                subs.push(push_single_noret(AST, push_empty()));
                // Single U8 cursor domain (CHANGES C1/D2-a).
                subs.push(push_num(head));
                subs.push(push_single_p1(PUT, cur, push_empty()));
                for _v in vars {
                    // len8 readable: cur < SIZE (no `+1` in the U8 domain).
                    subs.push(push_local_get(cur, s!("")));
                    subs.push(get());
                    subs.push(push_single(SIZE, push_empty()));
                    subs.push(lt_node());
                    subs.push(push_single_noret(AST, push_empty()));
                    // Read the length byte (cur < SIZE just asserted).
                    subs.push(get());
                    subs.push(push_local_get(cur, s!("")));
                    subs.push(push_inst(BYTE));
                    subs.push(push_single_p1(PUT, flen, push_empty()));
                    // Data fits: len < SIZE - cur (strict; safe under the
                    // walk invariant cur <= SIZE).
                    subs.push(push_local_get(flen, s!("")));
                    subs.push(get());
                    subs.push(push_single(SIZE, push_empty()));
                    subs.push(push_local_get(cur, s!("")));
                    subs.push(push_inst(SUB));
                    subs.push(lt_node());
                    subs.push(push_single_noret(AST, push_empty()));
                    // Advance: cur += 1 + len (safe: the fit assert above
                    // proved cur + 1 + len <= SIZE <= 255).
                    subs.push(push_local_get(cur, s!("")));
                    subs.push(push_num(1));
                    subs.push(push_inst(ADD));
                    subs.push(push_local_get(flen, s!("")));
                    subs.push(push_inst(ADD));
                    subs.push(push_single_p1(PUT, cur, push_empty()));
                }
                subs.push(get());
                subs.push(push_single(SIZE, push_empty()));
                subs.push(push_local_get(cur, s!("")));
                subs.push(eq_node());
                subs.push(push_single_noret(AST, push_empty()));
                for leaf in leaves.iter().filter(|l| l.ty == ValueTy::Address) {
                    subs.push(get());
                    subs.push(push_num(leaf.offset as u128));
                    subs.push(push_num(leaf.size as u128));
                    subs.push(push_inst(CUT));
                    subs.push(push_single_p1_hr(
                        true,
                        CTO,
                        ValueTy::Address as u8,
                        push_empty(),
                    ));
                    subs.push(push_inst_noret(POP));
                }
                // C5-4 bool normalization (registration row C⑤, L2+).
                Self::append_bool_norm_steps(&schema.layout, &mut subs);
            }
        }
        Box::new(Self::build_irlist(subs).expect("entry guard irlist"))
    }

    /// Entry decode guard for an ARMED framed `ref Struct` parameter (plan
    /// §8.4/§8.5/P6): `cast_param(Compo)` accepts both `list` and `map`, so
    /// the guard always asserts `TLIST`, `LENGTH == N`, and per-field
    /// `TIS`/nested value checks (full strength — the boundary only arms at
    /// L2+/L3), then drops the copy.
    pub(super) fn build_ref_entry_decode_guard(
        &self,
        slot: u8,
        schema: &StructSchema,
    ) -> Box<dyn IRNode> {
        use Bytecode::*;
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        subs.push(push_local_get(slot, s!("")));
        self.append_ref_decode_guard_steps(schema, &mut subs, AsDecodeStrength::Full);
        subs.push(push_inst_noret(POP));
        Box::new(Self::build_irlist(subs).expect("ref entry guard irlist"))
    }

    /// Exit boundary guard (plan §3.4/§8.4; CHANGES C4/C5-5, registration
    /// rows C②/C③④/C⑤/C⑦). The exit boundary exists ONLY on framed edges:
    /// L2 arms `external` exits (the contract boundary — unconditional both
    /// ways), L3 arms the whole framed table (insurance tier), and L0/L1
    /// plus instance-internal L2 bodies have NO exit guard at all (state
    /// isolation — the caller executes inside the same instance; ruling
    /// II-2). Armed exits are UNCONDITIONAL: the "provable source = zero
    /// instructions" narrowing does not apply at the boundary (C5-5, MIN
    /// policy-bit exemption; C12-R4 voids the narrowing). Spliced bodies
    /// never reach here (splice golden rule — IRNodeSpliceRet returns
    /// upstream).
    ///
    /// C2/G2: the COMPILE-TIME checks (cross-nominal struct, value/ref form
    /// distinctness, same-cluster scalar return, container exact match) run
    /// BEFORE the arming decision — at every guard level, on every function
    /// kind, always zero bytes. The arming decision (`exit_guard_arming`)
    /// now decides ONLY whether the RUNTIME guard bytes are emitted (decode
    /// walks, container walks). Before C2 these checks lived inside the
    /// armed arms, so an unarmed body (`-> u64` instance function at L2)
    /// compiled `return "x"` silently.
    pub(super) fn apply_fn_exit_guard(&mut self, expr: Box<dyn IRNode>) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        let Some(ret_l1) = self.structs.ret_l1.clone() else {
            return Ok(expr);
        };
        let src_l1 = self.l1_of(expr.as_ref());
        // ---- C2/G2: compile-time checks first (every level, zero bytes) ----
        match &ret_l1 {
            crate::ir::L1Ty::Struct(schema) => {
                // Cross-nominal reference source: same directed error as the
                // `as` bit (plan §3.7/P4).
                if let crate::ir::L1Ty::RefStruct(src) = &src_l1
                    && src.name != schema.name
                {
                    return Err(self.err_here(format!(
                        "cannot freeze 'ref {}' directly as '{}': nominal struct mismatch \
                         (plan §3.7/P4 — freeze with `q as bytes` first if reinterpreting)",
                        src.name, schema.name
                    )));
                }
            }
            crate::ir::L1Ty::RefStruct(schema) => {
                // Value-form source stays a directed compile error (§3.7).
                if let crate::ir::L1Ty::Struct(src) = &src_l1 {
                    return Err(self.err_here(format!(
                        "cannot decode value-form struct '{}' directly as `ref {}`: a value-form \
                         struct is `bytes`, not a `list` (plan §3.7)",
                        src.name, schema.name
                    )));
                }
            }
            crate::ir::L1Ty::Scalar(dst) => {
                if src_l1.is_known() {
                    let ok = match &src_l1 {
                        crate::ir::L1Ty::Scalar(src) => {
                            // `nil` is the null value of every slot type: a
                            // nil literal may serve any declared scalar
                            // return (address/bytes/bool included). Without
                            // this the G2 check would reject long-standing
                            // `return nil` faces (MultiSigWallet and kin).
                            *src == ValueTy::Nil || super::call::same_cluster_scalar(*src, *dst)
                        }
                        crate::ir::L1Ty::Struct(_) => *dst == ValueTy::Bytes,
                        crate::ir::L1Ty::RefStruct(_) => *dst == ValueTy::Compo,
                        crate::ir::L1Ty::List(_) | crate::ir::L1Ty::Map(_, _) => {
                            *dst == ValueTy::Compo
                        }
                        crate::ir::L1Ty::Dynamic
                        | crate::ir::L1Ty::Opaque
                        | crate::ir::L1Ty::Unknown => true,
                    };
                    if !ok {
                        return Err(self.err_here(format!(
                            "return value expects '{}', got '{}' \
                             (plan G1/G2/C2: cross-cluster return at every guard level; \
                             use `as {}`)",
                            dst.name(),
                            l1_desc(&src_l1),
                            dst.name()
                        )));
                    }
                }
            }
            crate::ir::L1Ty::List(_) | crate::ir::L1Ty::Map(_, _) => {
                // M3-container (plan §3.4/§3.6 D9): the compile-time check
                // stays at every level (zero bytes).
                self.check_container_assign(&ret_l1, expr.as_ref(), "return value", true)?;
            }
            _ => {}
        }
        // ---- arming decides only the runtime guard bytes ----
        let armed = self
            .structs
            .guard_level
            .exit_guard_arming(self.structs.framed_entry);
        if !armed {
            return self.unarmed_exit(expr, ret_l1);
        }
        match ret_l1 {
            crate::ir::L1Ty::Struct(schema) => {
                // A reference-form source must freeze (semantic conversion —
                // the declared return IS framed bytes); the frozen output is
                // fresh canonical bytes, so no source-TIS prefix is needed
                // behind it.
                let frozen_ref = matches!(&src_l1, crate::ir::L1Ty::RefStruct(_));
                let value = if frozen_ref {
                    self.build_ref_freeze(expr, &schema)?
                } else {
                    expr
                };
                let bytes_known = frozen_ref
                    || matches!(
                        &src_l1,
                        crate::ir::L1Ty::Scalar(ValueTy::Bytes) | crate::ir::L1Ty::Struct(_)
                    );
                let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
                subs.push(value);
                if !bytes_known {
                    // D-S15 source guard: a non-known-Bytes source may hold
                    // a U128/Nil that would satisfy a width check.
                    subs.push(push_inst(DUP));
                    subs.push(push_single_p1_hr(
                        true,
                        TIS,
                        ValueTy::Bytes as u8,
                        push_empty(),
                    ));
                    subs.push(push_single_noret(AST, push_empty()));
                }
                self.append_value_decode_guard_steps(&schema, &mut subs, AsDecodeStrength::Full)?;
                let node = Box::new(Self::build_irlist(subs)?);
                Ok(Box::new(IRNodeTyped {
                    hrtv: true,
                    node,
                    l1: crate::ir::L1Ty::Struct(schema),
                }))
            }
            crate::ir::L1Ty::RefStruct(schema) => {
                // Unconditional boundary decode (C5-5): same-name ref
                // sources cross the boundary through the guard too.
                let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
                subs.push(expr);
                self.append_ref_decode_guard_steps(&schema, &mut subs, AsDecodeStrength::Full);
                let node = Box::new(Self::build_irlist(subs)?);
                Ok(Box::new(IRNodeTyped {
                    hrtv: true,
                    node,
                    l1: crate::ir::L1Ty::RefStruct(schema),
                }))
            }
            // Scalar returns: the compile-time check ran above; the boundary
            // adds no runtime bytes (the value crosses raw).
            crate::ir::L1Ty::Scalar(_) => Ok(expr),
            crate::ir::L1Ty::List(_) | crate::ir::L1Ty::Map(_, _) => {
                // On an ARMED boundary the declared container additionally
                // walks its elements before `RET` (C5-2/D4-a: entry + exit
                // both sides; D5-a: map keys + values).
                self.build_container_boundary_walk(expr, &ret_l1, true)
            }
            _ => Ok(expr),
        }
    }

    /// The unarmed exit path (L0/L1 anywhere; instance-internal bodies at
    /// L2/L3-by-arming): NO runtime guard bytes. Compile-time checks stay
    /// (zero bytes — they run in the armed arms below; here only the
    /// semantic-conversion remainder applies): a `ref T` source returned as
    /// value-form `T` still freezes, because list → framed bytes is the
    /// CONVERSION the declared return type demands, not a guard. Everything
    /// else flows raw — the instance-internal caller owns the bytes
    /// (ruling II-2).
    fn unarmed_exit(
        &mut self,
        expr: Box<dyn IRNode>,
        ret_l1: crate::ir::L1Ty,
    ) -> Ret<Box<dyn IRNode>> {
        if let crate::ir::L1Ty::Struct(schema) = &ret_l1 {
            let src_l1 = self.l1_of(expr.as_ref());
            if let crate::ir::L1Ty::RefStruct(src) = src_l1
                && src.name == schema.name
            {
                let frozen = self.build_ref_freeze(expr, schema)?;
                return Ok(Box::new(IRNodeTyped {
                    hrtv: true,
                    node: frozen,
                    l1: crate::ir::L1Ty::Struct(schema.clone()),
                }));
            }
        }
        Ok(expr)
    }

    // ------------------------------------------------------------------
    // C5-2 container element walk (CHANGES C5, D4-a/D5-a; plan §3.4/§8.4)
    // ------------------------------------------------------------------

    /// Build the O(N) element walk for a declared `list<T>` / `map<K, V>`
    /// value: the container is copied into a temp slot (so the original
    /// stays in place on the stack — exit-safe; the entry side feeds the
    /// slot GET as `src`), then an `IRWHILE` index loop checks every element
    /// against its declared type. Map walks BOTH sides (keys + values;
    /// struct keys decode like values, D5-a). Bare `list`/`map` (no element
    /// sideband) never reach here — no declared type, nothing to walk.
    pub(super) fn build_container_boundary_walk(
        &mut self,
        src: Box<dyn IRNode>,
        l1: &crate::ir::L1Ty,
        keep: bool,
    ) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        let tmp = self.alloc_temp_slot()?;
        let mut subs: Vec<Box<dyn IRNode>> = Vec::new();
        subs.push(src);
        if keep {
            // Exit side: the walked value IS the return value — keep one
            // copy on the stack under the walk's temp copy.
            subs.push(push_inst(DUP));
        }
        subs.push(push_single_p1(PUT, tmp, push_empty()));
        match l1 {
            crate::ir::L1Ty::List(elem) => {
                // The wire Compo could carry a map where a list was
                // declared — assert the shape first.
                subs.push(push_local_get(tmp, s!("")));
                subs.push(push_single(TLIST, push_empty()));
                subs.push(push_single_noret(AST, push_empty()));
                self.append_elem_index_walk(&mut subs, tmp, elem)?;
            }
            crate::ir::L1Ty::Map(k, v) => {
                subs.push(push_local_get(tmp, s!("")));
                subs.push(push_single(TMAP, push_empty()));
                subs.push(push_single_noret(AST, push_empty()));
                // D5-a: keys are declared contract too. The KEYS projection
                // yields the map's CANONICAL KEY BYTES (Value::Bytes — the
                // `extract_key_bytes` normalization), so the key side checks
                // the declared key SHAPE over those bytes (see
                // `append_map_key_shape_steps`); the value side checks the
                // declared value TYPE over the original typed values.
                let kl = self.alloc_temp_slot()?;
                subs.push(push_local_get(tmp, s!("")));
                subs.push(push_single(KEYS, push_empty()));
                subs.push(push_single_p1(PUT, kl, push_empty()));
                self.append_key_shape_index_walk(&mut subs, kl, k)?;
                let vl = self.alloc_temp_slot()?;
                subs.push(push_local_get(tmp, s!("")));
                subs.push(push_single(VALUES, push_empty()));
                subs.push(push_single_p1(PUT, vl, push_empty()));
                self.append_elem_index_walk(&mut subs, vl, v)?;
            }
            _ => {
                return Err(self.err_here(String::from(
                    "internal: container element walk on a non-container type",
                )));
            }
        }
        Ok(Box::new(Self::build_irlist(subs)?))
    }

    /// The index loop over one list held in slot `lst`: seed `i = 0`, then
    /// `while i < LENGTH(lst) { guard(lst[i]); i += 1 }`. The element guard
    /// consumes the element; the loop body is stack-neutral (`IRBLOCK`
    /// pops children, belt-and-suspenders).
    fn append_elem_index_walk(
        &mut self,
        subs: &mut Vec<Box<dyn IRNode>>,
        lst: u8,
        elem: &crate::ir::ContainerElemTy,
    ) -> Ret<()> {
        use Bytecode::*;
        let get_lst = || push_local_get(lst, s!(""));
        let i = self.alloc_temp_slot()?;
        subs.push(push_num(0));
        subs.push(push_single_p1(PUT, i, push_empty()));
        let mut cond: Vec<Box<dyn IRNode>> = Vec::new();
        cond.push(push_local_get(i, s!("")));
        cond.push(get_lst());
        cond.push(push_single(LENGTH, push_empty()));
        cond.push(lt_node());
        // The loop body is an IRBLOCK of TWO grouped statements (the block
        // pops each child's trailing value, so every child must be
        // stack-neutral — grouping keeps the guard sequence and the
        // increment each one child).
        let mut guard_stmt: Vec<Box<dyn IRNode>> = Vec::new();
        guard_stmt.push(get_lst());
        guard_stmt.push(push_local_get(i, s!("")));
        guard_stmt.push(push_inst(ITEMGET));
        self.append_elem_decode_steps(&mut guard_stmt, elem)?;
        // i += 1 (after the guard passed; the loop re-asserts the bound).
        let mut step_stmt: Vec<Box<dyn IRNode>> = Vec::new();
        step_stmt.push(push_local_get(i, s!("")));
        step_stmt.push(push_num(1));
        step_stmt.push(push_inst(ADD));
        step_stmt.push(push_single_p1(PUT, i, push_empty()));
        let body: Vec<Box<dyn IRNode>> = vec![
            Box::new(Self::build_irlist(guard_stmt)?),
            Box::new(Self::build_irlist(step_stmt)?),
        ];
        subs.push(push_double_box(
            IRWHILE,
            Box::new(Self::build_irlist(cond)?),
            Box::new(IRNodeArray::from_vec(body, Bytecode::IRBLOCK)?),
        ));
        Ok(())
    }

    /// The index loop over one map's KEYS list (canonical key bytes): the
    /// per-key guard is the declared key SHAPE, not a `TIS` tag — the
    /// projection replaced the typed keys with their byte normalization.
    fn append_key_shape_index_walk(
        &mut self,
        subs: &mut Vec<Box<dyn IRNode>>,
        lst: u8,
        key: &crate::ir::ContainerElemTy,
    ) -> Ret<()> {
        use Bytecode::*;
        let get_lst = || push_local_get(lst, s!(""));
        let i = self.alloc_temp_slot()?;
        subs.push(push_num(0));
        subs.push(push_single_p1(PUT, i, push_empty()));
        let mut cond: Vec<Box<dyn IRNode>> = Vec::new();
        cond.push(push_local_get(i, s!("")));
        cond.push(get_lst());
        cond.push(push_single(LENGTH, push_empty()));
        cond.push(lt_node());
        let mut guard_stmt: Vec<Box<dyn IRNode>> = Vec::new();
        guard_stmt.push(get_lst());
        guard_stmt.push(push_local_get(i, s!("")));
        guard_stmt.push(push_inst(ITEMGET));
        // Canonical key bytes shape checks (see the walk caller for why
        // this is not a `TIS`):
        //   uint K   — minimal big-endian bytes never exceed K's width (a
        //              wider key byte blob cannot come from the declared
        //              uint; the U8(5) ≡ U64(5) width-mangle inside the
        //              width bound is unobservable here — registered as
        //              the key walk's reachability limit, D5-a);
        //   Address  — exactly 21 bytes + version-byte CTO;
        //   Bytes K  — non-empty (the extract-time law re-pinned);
        //   struct K — unreachable (§3.6 D9 forbids struct keys); the
        //              full value decode arm stays for exhaustiveness.
        match key {
            crate::ir::ContainerElemTy::Scalar(
                ValueTy::U8 | ValueTy::U16 | ValueTy::U32 | ValueTy::U64 | ValueTy::U128,
            ) => {
                let width = match key {
                    crate::ir::ContainerElemTy::Scalar(ValueTy::U8) => 1u128,
                    crate::ir::ContainerElemTy::Scalar(ValueTy::U16) => 2,
                    crate::ir::ContainerElemTy::Scalar(ValueTy::U32) => 4,
                    crate::ir::ContainerElemTy::Scalar(ValueTy::U64) => 8,
                    _ => 16,
                };
                guard_stmt.push(push_inst(DUP));
                guard_stmt.push(push_single(SIZE, push_empty()));
                guard_stmt.push(push_num(width));
                guard_stmt.push(le_node());
                guard_stmt.push(push_single_noret(AST, push_empty()));
            }
            crate::ir::ContainerElemTy::Scalar(ValueTy::Address) => {
                guard_stmt.push(push_inst(DUP));
                guard_stmt.push(push_single(SIZE, push_empty()));
                guard_stmt.push(push_num(21));
                guard_stmt.push(eq_node());
                guard_stmt.push(push_single_noret(AST, push_empty()));
                guard_stmt.push(push_inst(DUP));
                guard_stmt.push(push_num(0));
                guard_stmt.push(push_num(21));
                guard_stmt.push(push_inst(CUT));
                guard_stmt.push(push_single_p1_hr(
                    true,
                    CTO,
                    ValueTy::Address as u8,
                    push_empty(),
                ));
                guard_stmt.push(push_inst_noret(POP));
            }
            crate::ir::ContainerElemTy::Scalar(ValueTy::Bytes) => {
                guard_stmt.push(push_inst(DUP));
                guard_stmt.push(push_single(SIZE, push_empty()));
                guard_stmt.push(push_num(0));
                guard_stmt.push(push_inst(GT));
                guard_stmt.push(push_single_noret(AST, push_empty()));
            }
            crate::ir::ContainerElemTy::Struct(schema) => {
                guard_stmt.push(push_inst(DUP));
                guard_stmt.push(push_single_p1_hr(
                    true,
                    TIS,
                    ValueTy::Bytes as u8,
                    push_empty(),
                ));
                guard_stmt.push(push_single_noret(AST, push_empty()));
                self.append_value_decode_guard_steps(
                    schema,
                    &mut guard_stmt,
                    AsDecodeStrength::Full,
                )?;
            }
            crate::ir::ContainerElemTy::Scalar(_) => {
                // Bool/Nil keys are grammar-rejected (§3.6 D9) — nothing to
                // check; the arm exists for exhaustiveness only.
            }
        }
        // The guard consumed its own DUP copies; the walked key stays on
        // the stack — drop it (walk-only).
        guard_stmt.push(push_inst_noret(POP));
        // i += 1
        let mut step_stmt: Vec<Box<dyn IRNode>> = Vec::new();
        step_stmt.push(push_local_get(i, s!("")));
        step_stmt.push(push_num(1));
        step_stmt.push(push_inst(ADD));
        step_stmt.push(push_single_p1(PUT, i, push_empty()));
        let body: Vec<Box<dyn IRNode>> = vec![
            Box::new(Self::build_irlist(guard_stmt)?),
            Box::new(Self::build_irlist(step_stmt)?),
        ];
        subs.push(push_double_box(
            IRWHILE,
            Box::new(Self::build_irlist(cond)?),
            Box::new(IRNodeArray::from_vec(body, Bytecode::IRBLOCK)?),
        ));
        Ok(())
    }

    /// One element's boundary guard (§8.4 reference-decode norm): a scalar
    /// element asserts its type tag; a struct element runs the source-TIS
    /// prefix (element items are untyped scalars — a 16-byte `U128` can
    /// masquerade as a 16-byte fixed struct) plus the FULL value decode
    /// (frame checks + address eager + bool normalization — the walk only
    /// ever arms at L2+ boundaries), then drops the validated copy.
    fn append_elem_decode_steps(
        &mut self,
        subs: &mut Vec<Box<dyn IRNode>>,
        elem: &crate::ir::ContainerElemTy,
    ) -> Ret<()> {
        use Bytecode::*;
        match elem {
            crate::ir::ContainerElemTy::Scalar(vt) => {
                subs.push(push_single_p1_hr(true, TIS, *vt as u8, push_empty()));
                subs.push(push_single_noret(AST, push_empty()));
            }
            crate::ir::ContainerElemTy::Struct(schema) => {
                subs.push(push_inst(DUP));
                subs.push(push_single_p1_hr(
                    true,
                    TIS,
                    ValueTy::Bytes as u8,
                    push_empty(),
                ));
                subs.push(push_single_noret(AST, push_empty()));
                self.append_value_decode_guard_steps(schema, subs, AsDecodeStrength::Full)?;
                subs.push(push_inst_noret(POP));
            }
        }
        Ok(())
    }

    fn parse_uint_suffix_cast(token: &Token) -> Option<(ValueTy, Bytecode)> {
        match token {
            Token::Keyword(KwTy::U8) => Some((ValueTy::U8, Bytecode::CU8)),
            Token::Keyword(KwTy::U16) => Some((ValueTy::U16, Bytecode::CU16)),
            Token::Keyword(KwTy::U32) => Some((ValueTy::U32, Bytecode::CU32)),
            Token::Keyword(KwTy::U64) => Some((ValueTy::U64, Bytecode::CU64)),
            Token::Keyword(KwTy::U128) => Some((ValueTy::U128, Bytecode::CU128)),
            _ => None,
        }
    }

    pub(crate) fn build_cast_node(left: Box<dyn IRNode>, ty: ValueTy) -> Box<dyn IRNode> {
        match ty {
            ValueTy::Bool | ValueTy::Address => {
                push_single_p1_hr(true, Bytecode::CTO, ty as u8, left)
            }
            ValueTy::U8 => push_single(Bytecode::CU8, left),
            ValueTy::U16 => push_single(Bytecode::CU16, left),
            ValueTy::U32 => push_single(Bytecode::CU32, left),
            ValueTy::U64 => push_single(Bytecode::CU64, left),
            ValueTy::U128 => push_single(Bytecode::CU128, left),
            ValueTy::Bytes => push_single(Bytecode::CBYTES, left),
            _ => never!(),
        }
    }

    /// MIN R1 same-type short-circuit for COMPILER-AUTO inserted casts
    /// (CHANGES C12 / absolute design law MIN, necessity criterion ③:
    /// compile-time proven → delete).
    /// `src` is the source's L1 scalar type established by the caller through
    /// the strict derivation chain (`l1_of`: construction / explicit `as` /
    /// decode-guard success retyping, framed-entry parameter typing,
    /// literal-const widths — better safe than sorry, no heuristics). When
    /// `src ≡ ty` the
    /// conversion is a compile-time proven runtime identity and emits ZERO
    /// instructions; every other pair (cross-width, cross-cluster, Unknown,
    /// Dynamic) pays the full `build_cast_node`.
    ///
    /// NEVER route user-written `as` lowering through here: a cast the user
    /// wrote down must survive verbatim (no change / no deletion / no extra
    /// attachments — the
    /// `1 as u8` literal same-width pin above keeps its CU8 so the
    /// serialization and the decompile round-trip stay stable). Only
    /// positions the compiler inserts on its own may call this.
    pub(crate) fn build_cast_node_auto(
        left: Box<dyn IRNode>,
        src: ValueTy,
        ty: ValueTy,
    ) -> Box<dyn IRNode> {
        if src == ty {
            return left;
        }
        Self::build_cast_node(left, ty)
    }

    fn build_is_node(subx: Box<dyn IRNode>, ty: ValueTy) -> Box<dyn IRNode> {
        match ty {
            ValueTy::Nil => push_single(Bytecode::TNIL, subx),
            _ => push_single_p1_hr(true, Bytecode::TIS, ty as u8, subx),
        }
    }

    pub(crate) fn extract_literal_value(node: &dyn IRNode) -> Ret<Option<Value>> {
        crate::lang::ir_literal_value(node)
    }

    fn check_uint_literal_overflow(n: u128, ty: ValueTy) -> Rerr {
        match ty {
            ValueTy::U8 if n > u8::MAX as u128 => {
                errf!("integer {} overflows u8 (max: {})", n, u8::MAX)
            }
            ValueTy::U16 if n > u16::MAX as u128 => {
                errf!("integer {} overflows u16 (max: {})", n, u16::MAX)
            }
            ValueTy::U32 if n > u32::MAX as u128 => {
                errf!("integer {} overflows u32 (max: {})", n, u32::MAX)
            }
            ValueTy::U64 if n > u64::MAX as u128 => {
                errf!("integer {} overflows u64 (max: {})", n, u64::MAX)
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn check_literal_as_cast(node: &dyn IRNode, target_ty: ValueTy) -> Rerr {
        let Some(mut literal) = Self::extract_literal_value(node)? else {
            return Ok(());
        };
        if literal.ty().is_uint() && target_ty.is_uint() {
            let n = literal.extract_u128()?;
            Self::check_uint_literal_overflow(n, target_ty)?;
        }
        match target_ty {
            ValueTy::Bool => literal.cast_bool()?,
            ValueTy::U8 => literal.cast_u8()?,
            ValueTy::U16 => literal.cast_u16()?,
            ValueTy::U32 => literal.cast_u32()?,
            ValueTy::U64 => literal.cast_u64()?,
            ValueTy::U128 => literal.cast_u128()?,
            ValueTy::Bytes => literal.cast_bytes()?,
            ValueTy::Address => literal.cast_addr()?,
            _ => {}
        }
        Ok(())
    }
}

fn uint_rank(ty: ValueTy) -> u8 {
    match ty {
        ValueTy::U8 => 1,
        ValueTy::U16 => 2,
        ValueTy::U32 => 3,
        ValueTy::U64 => 4,
        ValueTy::U128 => 5,
        _ => 0,
    }
}

fn rank_ty(rank: u8) -> ValueTy {
    match rank {
        1 => ValueTy::U8,
        2 => ValueTy::U16,
        3 => ValueTy::U32,
        4 => ValueTy::U64,
        _ => ValueTy::U128,
    }
}

fn widest(a: u8, b: u8) -> Option<u8> {
    let m = a.max(b);
    (m > 0).then_some(m)
}

fn assign_symbol_text(inst: Bytecode) -> &'static str {
    match inst {
        Bytecode::ADD => "+",
        Bytecode::SUB => "-",
        Bytecode::MUL => "*",
        Bytecode::DIV => "/",
        _ => "?",
    }
}

pub(super) fn l1_desc(l1: &crate::ir::L1Ty) -> String {
    match l1 {
        crate::ir::L1Ty::Scalar(t) => t.name().to_string(),
        crate::ir::L1Ty::Struct(s) => s.name.clone(),
        crate::ir::L1Ty::RefStruct(s) => format!("ref {}", s.name),
        crate::ir::L1Ty::List(elem) => format!("list<{}>", elem.desc()),
        crate::ir::L1Ty::Map(k, v) => format!("map<{}, {}>", k.desc(), v.desc()),
        crate::ir::L1Ty::Dynamic => "dynamic".to_string(),
        // C2: a table-unmodeled shape — reads like `dynamic` because it
        // carries the Dynamic treatment (framed boundary pass / `as T` hint).
        crate::ir::L1Ty::Opaque => "opaque".to_string(),
        crate::ir::L1Ty::Unknown => "unknown".to_string(),
    }
}

pub(super) fn width_hint(l1: &crate::ir::L1Ty) -> String {
    match l1 {
        crate::ir::L1Ty::Scalar(t) => match t {
            ValueTy::U8 => "u8".to_string(),
            ValueTy::U16 => "u16".to_string(),
            ValueTy::U32 => "u32".to_string(),
            ValueTy::U64 => "u64".to_string(),
            ValueTy::U128 => "u128".to_string(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// The `EQ` comparison over two stack values (nodes evaluate to nothing).
fn eq_node() -> Box<dyn IRNode> {
    Box::new(IRNodeDouble {
        hrtv: true,
        inst: Bytecode::EQ,
        subx: push_empty(),
        suby: push_empty(),
    })
}

fn ge_node() -> Box<dyn IRNode> {
    Box::new(IRNodeDouble {
        hrtv: true,
        inst: Bytecode::GE,
        subx: push_empty(),
        suby: push_empty(),
    })
}

/// Strict `LT` (used by the C1 varlen walk: width-agnostic u128 compare,
/// never overflows — unlike the `ADD`-shaped bounds it replaces).
fn lt_node() -> Box<dyn IRNode> {
    Box::new(IRNodeDouble {
        hrtv: true,
        inst: Bytecode::LT,
        subx: push_empty(),
        suby: push_empty(),
    })
}

fn le_node() -> Box<dyn IRNode> {
    Box::new(IRNodeDouble {
        hrtv: true,
        inst: Bytecode::LE,
        subx: push_empty(),
        suby: push_empty(),
    })
}

/// A bare cast instruction for a value already on the stack.
fn cast_inst_node(ty: ValueTy) -> Box<dyn IRNode> {
    let inst = match ty {
        ValueTy::U8 => Bytecode::CU8,
        ValueTy::U16 => Bytecode::CU16,
        ValueTy::U32 => Bytecode::CU32,
        ValueTy::U64 => Bytecode::CU64,
        ValueTy::U128 => Bytecode::CU128,
        ValueTy::Bytes => Bytecode::CBYTES,
        ValueTy::Bool | ValueTy::Address => Bytecode::CTO,
        _ => panic!("no cast instruction for this type"),
    };
    push_single(inst, push_empty())
}

/// C8 (plan §C8 task 2): simulate one runtime scalar op over two
/// compile-time known values, mirroring the interpreter faces exactly —
/// `arithmetic_args2` joins the runtime widths first, then the checked
/// per-width math runs (`vm/src/interpreter/instruction.rs`: `ahmtdo!`
/// checked add/sub/mul/div/rem, `pow_checked`, `bit_shl`/`bit_shr`).
/// `Some(desc)` = the operation provably faults at runtime (the C8 warning
/// text carries it verbatim). `None` = it succeeds, or the operands are not
/// both uints — a face the G4 cluster check already owns before the fold.
fn const_op_runtime_fault(
    op: OpTy,
    lval: &crate::value::Value,
    rval: &crate::value::Value,
) -> Option<String> {
    use crate::value::Value;
    use crate::value::ValueTy::*;
    let Ok((a, b)) = Value::arithmetic_args2(lval, rval) else {
        return None;
    };
    let width = a.ty();
    let (max, bits) = match width {
        U8 => (u8::MAX as u128, 8u32),
        U16 => (u16::MAX as u128, 16),
        U32 => (u32::MAX as u128, 32),
        U64 => (u64::MAX as u128, 64),
        _ => (u128::MAX, 128),
    };
    let (Ok(x), Ok(y)) = (a.extract_u128(), b.extract_u128()) else {
        return None;
    };
    let sym = op.symbol();
    let pair = format!("'{x} {sym} {y}' over '{}'", width.name());
    let faults = match op {
        OpTy::ADD => x.checked_add(y).map(|v| v <= max) != Some(true),
        OpTy::SUB => x.checked_sub(y).is_none(),
        OpTy::MUL => x.checked_mul(y).map(|v| v <= max) != Some(true),
        OpTy::DIV | OpTy::MOD => y == 0,
        OpTy::POW => {
            // `pow_checked` converts the exponent through u32 first
            // (`exp_u32`) — a larger exponent faults before the base is
            // even looked at, `1 ** huge` included.
            let Ok(e) = u32::try_from(y) else {
                return Some(format!("{pair}: the exponent does not fit u32"));
            };
            x.checked_pow(e).map(|v| v <= max) != Some(true)
        }
        OpTy::BSHL => {
            // `bit_shl` = same-width `checked_shl`: a shift at/over the
            // width faults, a shifted-out high bit faults.
            y >= u128::from(bits) || x.checked_shl(y as u32).map(|v| v <= max) != Some(true)
        }
        OpTy::BSHR => {
            // Same-width `checked_shr`: a shift at/over the width faults.
            y >= u128::from(bits)
        }
        _ => false,
    };
    faults.then(|| match op {
        OpTy::DIV | OpTy::MOD => format!("{pair}: division by zero"),
        OpTy::BSHL | OpTy::BSHR => format!("{pair}: shift overflows the width"),
        _ => format!("{pair}: the result does not fit the width"),
    })
}
