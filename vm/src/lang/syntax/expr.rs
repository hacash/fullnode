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
            match Self::combine_uint_literals(op, left, right)? {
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
            let yes = self.with_ternary_true_branch(true, |s| s.parse_expr_bp(0))?;
            yes.checkretval()?;
            if !self.cursor.eat_keyword(KwTy::Colon) {
                return Err(self.err_here("ternary expression missing ':' after '?'"));
            }
            let no = self.parse_expr_bp(0)?;
            no.checkretval()?;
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

    fn combine_uint_literals(
        op: OpTy,
        left: Box<dyn IRNode>,
        right: Box<dyn IRNode>,
    ) -> Ret<UintLiteralCombine> {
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
        if matches!(op, OpTy::BSHL | OpTy::BSHR) {
            let (x, y) = Value::arithmetic_args2(&left_value, &right_value)?;
            let shifted = match op {
                OpTy::BSHL => crate::value::bit_shl(&x, &y),
                _ => crate::value::bit_shr(&x, &y),
            };
            return match shifted {
                Ok(value) => Ok(UintLiteralCombine::Folded(Self::build_cast_node(
                    push_num(value.extract_u128()?),
                    value.ty(),
                ))),
                // Keep faults at runtime, including in branches that may not execute.
                Err(_) => Ok(UintLiteralCombine::Keep(left, right)),
            };
        }
        let folded = match op {
            OpTy::ADD => a.checked_add(b),
            OpTy::SUB => a.checked_sub(b),
            OpTy::MUL => a.checked_mul(b),
            OpTy::DIV if b != 0 => Some(a / b),
            OpTy::MOD if b != 0 => Some(a % b),
            OpTy::POW => u32::try_from(b).ok().and_then(|e| a.checked_pow(e)),
            OpTy::BAND => Some(a & b),
            OpTy::BXOR => Some(a ^ b),
            OpTy::BOR => Some(a | b),
            _ => None,
        };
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
        ) {
            let Some(value) = folded else {
                if matches!(op, OpTy::ADD | OpTy::MUL | OpTy::POW) {
                    return errf!("integer literal expression exceeds u128");
                }
                let (subx, suby) = Self::align_uint_literal_widths(left, right);
                return Ok(UintLiteralCombine::Keep(subx, suby));
            };
            // Floor is the wider operand width, then any suffix (`100u64`).
            // The folded value widens past that floor when it no longer fits,
            // so `255u8 + 1u8` is `u16` while `300 - 50` stays `u16`.
            let mut ty = Self::uint_width_of(value);
            let left_ty = Self::literal_produced_width(left.as_ref());
            let right_ty = Self::literal_produced_width(right.as_ref());
            let operand_ty = if Self::uint_width_rank(right_ty) > Self::uint_width_rank(left_ty) {
                right_ty
            } else {
                left_ty
            };
            if Self::uint_width_rank(operand_ty) > Self::uint_width_rank(ty) {
                ty = operand_ty;
            }
            if let Some(floor) = Self::literal_suffix_floor(left.as_ref())
                .into_iter()
                .chain(Self::literal_suffix_floor(right.as_ref()))
                .max_by_key(|ty| Self::uint_width_rank(*ty))
            {
                if Self::uint_width_rank(floor) > Self::uint_width_rank(ty) {
                    ty = floor;
                }
                return Ok(UintLiteralCombine::Folded(Self::build_cast_node(
                    push_num(value),
                    ty,
                )));
            }
            return Ok(UintLiteralCombine::Folded(Self::emit_uint_literal(
                value, ty,
            )));
        }
        if matches!(op, OpTy::CAT) {
            return Ok(UintLiteralCombine::Keep(left, right));
        }
        let (subx, suby) = Self::align_uint_literal_widths(left, right);
        Ok(UintLiteralCombine::Keep(subx, suby))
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

    fn emit_uint_literal(value: u128, ty: ValueTy) -> Box<dyn IRNode> {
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

    fn uint_width_of(n: u128) -> ValueTy {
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

    fn uint_width_rank(ty: ValueTy) -> u8 {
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
    fn literal_suffix_floor(node: &dyn IRNode) -> Option<ValueTy> {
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

    fn literal_produced_width(node: &dyn IRNode) -> ValueTy {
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

    fn cast_literal_up(node: Box<dyn IRNode>, ty: ValueTy) -> Box<dyn IRNode> {
        if Self::uint_width_rank(Self::literal_produced_width(node.as_ref()))
            >= Self::uint_width_rank(ty)
        {
            node
        } else {
            Self::build_cast_node(node, ty)
        }
    }

    fn literal_inner(mut node: &dyn IRNode) -> &dyn IRNode {
        while let Some(wrap) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
            node = wrap.node.as_ref();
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
            Token::Keyword(KwTy::This) => self.parse_identifier_expr("this".to_string()),
            Token::Keyword(KwTy::Self_) => self.parse_identifier_expr("self".to_string()),
            Token::Keyword(KwTy::Upper) => self.parse_identifier_expr("upper".to_string()),
            Token::Keyword(KwTy::Super) => self.parse_identifier_expr("super".to_string()),
            Token::Keyword(KwTy::Tuple) => self.parse_identifier_expr("tuple".to_string()),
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
            other => Err(self.err_here(format!(
                "unsupported token {}",
                crate::lang::token_desc(&other)
            ))),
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
            Some(Token::Keyword(sep @ (KwTy::Dot | KwTy::Colon | KwTy::DColon))) => {
                if *sep == KwTy::Colon && self.mode.ternary_true_branch {
                    return self.link_symbol(&id);
                }
                let sep = *sep;
                self.cursor.next()?;
                self.parse_identifier_receiver_call(id, sep)
            }
            _ => self.link_symbol(&id),
        }
    }

    fn parse_integer_with_suffix_literal(&mut self, n: u128, kw: KwTy) -> Ret<Box<dyn IRNode>> {
        let num_node = push_num(n);
        let token = Token::Keyword(kw);
        let Some((ty, inst)) = Self::parse_uint_suffix_cast(&token) else {
            return Ok(num_node);
        };
        Self::check_uint_literal_overflow(n, ty)?;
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
        let cond = self.parse_required_item()?;
        cond.checkretval()?;
        let keep_retval = self.mode.expect_retval;
        // A spliced helper used in expression position (`signed(a) == 1`)
        // still contains statement `if cond { return 1 }` without else,
        // followed by a later `return`. Parse that as a statement if so
        // `return` inside is an early splice exit (WP-R6). `if … else …`
        // as the whole helper body stays an if-expression (golden tests).
        let has_else = self.cursor.group_followed_by_else();
        let then_keep = keep_retval && has_else;
        let then_block = Box::new(self.parse_group_block(then_keep)?);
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
            return Ok(Box::new(node));
        }
        node.subz = if self.cursor.eat_keyword(KwTy::If) {
            self.with_expect_retval(keep_retval, |s| s.parse_if_expr())?
        } else {
            Box::new(self.parse_group_block(keep_retval)?)
        };
        Ok(Box::new(node))
    }

    fn parse_while_expr(&mut self) -> Ret<Box<dyn IRNode>> {
        let cond = self.parse_required_item()?;
        cond.checkretval()?;
        let body = self.with_loop_scope(|s| Ok(Box::new(s.parse_group_block(false)?)))?;
        Ok(push_double_box(Bytecode::IRWHILE, cond, body))
    }

    fn try_parse_postfix(&mut self, left: &mut Box<dyn IRNode>) -> Ret<bool> {
        match self.cursor.peek() {
            Some(Token::Partition('[')) => {
                self.cursor.next()?;
                left.checkretval()?;
                let key = self.parse_required_item()?;
                key.checkretval()?;
                self.cursor
                    .expect_partition(']', "item get statement format invalid")?;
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
                } else if let Some((receiver, index)) = Self::assign_item_target(left.as_ref()) {
                    // `l[i] = v` / `l[i][j] = v` / `l[i] += v`: the target is the
                    // ITEMGET built by the `[` postfix; locals above stay PUT/XOP.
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
                let token = self.cursor.next()?;
                let Some(target_ty) = Self::parse_scalar_value_ty(&token) else {
                    return errf!("<as> expression format invalid");
                };
                Self::check_literal_as_cast(left.as_ref(), target_ty)?;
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
                let mut node = match &token {
                    Token::Keyword(KwTy::List) => push_single(Bytecode::TLIST, source),
                    Token::Keyword(KwTy::Map) => push_single(Bytecode::TMAP, source),
                    Token::Identifier(name) => {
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
