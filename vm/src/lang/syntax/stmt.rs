use super::*;

impl Syntax {
    pub(super) fn parse_item(&mut self) -> Ret<Option<Box<dyn IRNode>>> {
        if self.cursor.at_end() {
            return Ok(None);
        }
        let item = match self.cursor.peek() {
            Some(Token::Keyword(KwTy::Const)) => {
                self.cursor.next()?;
                self.parse_const_stmt()?
            }
            Some(Token::Keyword(KwTy::Var)) => {
                self.cursor.next()?;
                self.parse_local_stmt(SlotKind::Var)?
            }
            Some(Token::Keyword(KwTy::Let)) => {
                self.cursor.next()?;
                self.parse_local_stmt(SlotKind::Let)?
            }
            Some(Token::Keyword(KwTy::Bind)) => {
                self.cursor.next()?;
                self.parse_bind_stmt()?
            }
            Some(Token::Keyword(KwTy::Lib)) => {
                self.cursor.next()?;
                self.parse_lib_stmt()?
            }
            Some(Token::Keyword(KwTy::Param)) => {
                self.cursor.next()?;
                self.parse_param_stmt()?
            }
            Some(Token::Keyword(KwTy::ByteCode)) => {
                self.cursor.next()?;
                self.parse_bytecode_stmt()?
            }
            Some(Token::Keyword(KwTy::Log)) => {
                self.cursor.next()?;
                self.parse_log_stmt()?
            }
            Some(Token::Keyword(KwTy::Require)) => {
                self.cursor.next()?;
                self.parse_require_stmt()?
            }
            Some(Token::Keyword(KwTy::Assert)) => self.parse_assert_stmt()?,
            Some(Token::Keyword(KwTy::Throw)) => {
                self.cursor.next()?;
                self.parse_single_value_stmt(
                    Bytecode::ERR,
                    "throw arguments must be expressions with return values",
                )?
            }
            Some(Token::Keyword(KwTy::Return)) => {
                self.cursor.next()?;
                // WP-C (§3.2.5) / WP-R6 (REFACTOR-LIST §6): inside a spliced
                // body, `return` has no call frame.
                // - Value-position construction (an if-else expression
                //   branch, a block expression): the wrapped value becomes
                //   the block's/branch's value — a transparent marker the
                //   sequence parsers treat as a terminator (WP-C semantics,
                //   unchanged, byte-identical).
                // - Statement-position construction (any nesting depth:
                //   while body, statement-if branch, hand-written block):
                //   an early return, degraded per the splice exit patch
                //   list (`SpliceRetMode`) — legal since WP-R6. A bare
                //   `return` (void exit) is only valid there.
                // The splicer's own top level handles its tail `return`
                // before parse_item runs.
                if self.mode.in_splice {
                    let ctx = self
                        .splice_ctx
                        .clone()
                        .expect("in_splice implies splice_ctx");
                    if !self.mode.expect_retval {
                        // Bare `return` (void exit): the next token closes
                        // the block, no value follows.
                        let bare = matches!(
                            self.cursor.peek(),
                            Some(Token::Partition('}' | ')' | ']'))
                                | Some(Token::Keyword(KwTy::End))
                        );
                        let node = if bare {
                            push_empty()
                        } else {
                            let value = self.parse_required_item()?;
                            if !value.hasretval() {
                                return errf!(
                                    "return arguments must be expressions with return values"
                                );
                            }
                            value
                        };
                        ctx.borrow_mut().early_count += 1;
                        return Ok(Some(Box::new(crate::ir::IRNodeSpliceRet {
                            node,
                            ctx,
                            early: true,
                        })));
                    }
                    let value = self.parse_required_item()?;
                    if !value.hasretval() {
                        return errf!("return arguments must be expressions with return values");
                    }
                    return Ok(Some(Box::new(crate::ir::IRNodeSpliceRet {
                        node: value,
                        ctx,
                        early: false,
                    })));
                }
                self.parse_single_value_stmt(
                    Bytecode::RET,
                    "return arguments must be expressions with return values",
                )?
            }
            Some(Token::Keyword(KwTy::Abort)) => self.parse_abort_stmt()?,
            Some(Token::Keyword(KwTy::End)) => {
                self.cursor.next()?;
                // WP-C: `end` is the frame-less natural terminator of the
                // splice's own top level (handled by the splicer); inside any
                // nested block it has no expressible meaning — reject with
                // the rewrite hint.
                if self.mode.in_splice {
                    return errf!(
                        "{}'end' inside a nested block of a spliced (unit-function) \
                         body is not supported: the splice has no call frame to \
                         terminate; rewrite the block as a value-position if-else \
                         expression",
                        self.pos_here()
                    );
                }
                push_inst_noret(Bytecode::END)
            }
            Some(Token::Keyword(KwTy::Break)) => {
                self.cursor.next()?;
                if self.mode.expect_retval {
                    return errf!("break statement cannot be used as expression");
                }
                if self.mode.loop_depth == 0 {
                    return errf!("break can only be used inside while loop");
                }
                push_inst_noret(Bytecode::IRBREAK)
            }
            Some(Token::Keyword(KwTy::Continue)) => {
                self.cursor.next()?;
                if self.mode.expect_retval {
                    return errf!("continue statement cannot be used as expression");
                }
                if self.mode.loop_depth == 0 {
                    return errf!("continue can only be used inside while loop");
                }
                push_inst_noret(Bytecode::IRCONTINUE)
            }
            _ => self.parse_expr_bp(0)?,
        };
        Ok(Some(item))
    }

    pub(super) fn parse_param_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        self.cursor.expect_partition('{', "param format invalid")?;
        let mut params = 0u8;
        let mut names = Vec::new();
        loop {
            self.cursor.skip_soft_separators();
            match self.cursor.next()? {
                Token::Partition('}') => break,
                Token::Identifier(id) => {
                    if params == u8::MAX {
                        return errf!("param index overflow");
                    }
                    names.push(id.clone());
                    self.bind_slot(id, params, SlotKind::Param)?;
                    params += 1;
                }
                _ => return errf!("param format invalid"),
            }
        }
        if params == 0 {
            return errf!("at least one param required");
        }
        self.emit.source_map.register_param_names(names)?;
        self.emit.source_map.register_param_prelude_count(params)?;
        Self::build_param_prelude(params as usize, false)
    }

    fn parse_local_stmt(&mut self, kind: SlotKind) -> Ret<Box<dyn IRNode>> {
        let Token::Identifier(name) = self.cursor.next()? else {
            return errf!(
                "{} statement format invalid",
                maybe!(matches!(kind, SlotKind::Let), "let", "var")
            );
        };
        let explicit_idx = match self.cursor.peek() {
            Some(Token::Identifier(alias)) => Self::parse_slot_alias(alias),
            _ => None,
        };
        if explicit_idx.is_some() {
            self.cursor.next()?;
        }
        let value = if self.cursor.eat_keyword(KwTy::Assign) {
            let expr = self.parse_required_item()?;
            if !expr.hasretval() {
                return errf!(
                    "{} initializer must be expressions with return values; do not use bind/var/let declarations directly",
                    maybe!(matches!(kind, SlotKind::Let), "let", "var")
                );
            }
            Some(expr)
        } else {
            None
        };
        match (explicit_idx, value) {
            (idx, Some(value)) => self.bind_slot_with_value(name, idx, value, kind),
            (Some(idx), None) => self.bind_slot(name, idx, kind),
            _ => errf!(
                "{} statement format invalid",
                maybe!(matches!(kind, SlotKind::Let), "let", "var")
            ),
        }
    }

    fn parse_bind_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        let Token::Identifier(name) = self.cursor.next()? else {
            return errf!("bind statement format invalid");
        };
        self.cursor
            .expect_keyword(KwTy::Assign, "bind statement format invalid")?;
        let expr = self.parse_required_item()?;
        expr.checkretval()?;
        self.bind_macro(name, expr)?;
        Ok(push_empty())
    }

    fn parse_const_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        let Token::Identifier(name) = self.cursor.next()? else {
            return errf!("const statement format invalid");
        };
        let explicit_ty = if self.cursor.eat_keyword(KwTy::Colon) {
            let ty_token = self.cursor.next()?;
            let Some(ty) = crate::lang::parse_const_value_ty(&ty_token) else {
                return errf!("const statement type invalid");
            };
            Some(ty)
        } else {
            None
        };
        self.cursor
            .expect_keyword(KwTy::Assign, "const statement format invalid")?;
        let token = self.cursor.next()?;
        let literal = crate::lang::parse_const_literal(token, explicit_ty)?;
        self.register_const_symbol(name.clone(), clone_box(literal.node.as_ref()))?;
        self.emit.source_map.register_const(name, literal.display)?;
        Ok(push_empty())
    }

    /// plan §domain-table — the function-body `lib` statement: it serves ONLY the
    /// standalone compile/decompile paths (no unit injection — a unit's
    /// projection comes from its own domain table, never a body-local
    /// line). Slot rules: no duplicate name / taken slot (`bind_lib`),
    /// never the injected band 200..=255 — a body-local `lib` line IS a
    /// link line (an address binding for the compact addr track), and the
    /// injected band may never be given to a link line; 254/255
    /// additionally are the harness `test`/`main` slots. Slot 0 is the
    /// main-call signer slot, so a BARE `lib X = 0` is rejected; the
    /// explicit-address form `lib X = 0: <contract>` stays legal — it is
    /// the standalone P2SH lockbox link, whose adrlibs table starts at 0
    /// and has no signer.
    fn parse_lib_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        let Token::Identifier(name) = self.cursor.next()? else {
            return errf!("lib statement format invalid");
        };
        self.cursor
            .expect_keyword(KwTy::Assign, "lib statement format invalid")?;
        let Token::Integer(idx) = self.cursor.next()? else {
            return errf!("lib statement format invalid");
        };
        if idx > u8::MAX as u128 {
            return errf!("lib statement link index overflow");
        }
        let idx = idx as u8;
        if idx >= crate::fitshc::INJECTED_SLOT_MIN {
            return errf!(
                "lib '{name}' cannot take injected slot {idx} (200..=255 never go to link \
                 lines; 254/255 are additionally the harness 'test'/'main' slots)"
            );
        }
        let addr = if self.cursor.eat_keyword(KwTy::Colon) {
            let Token::Address(addr) = self.cursor.next()? else {
                return errf!("lib statement format invalid");
            };
            Some(addr as FieldAddress)
        } else {
            None
        };
        if idx == 0 && addr.is_none() {
            return errf!(
                "lib '{name}' cannot take slot 0 without an explicit contract address \
                 (the main-call signer slot; a standalone P2SH lockbox link may bind 0)"
            );
        }
        self.bind_lib(name, idx, addr)?;
        Ok(push_empty())
    }

    fn parse_log_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        let (open, close) = match self.cursor.peek() {
            Some(Token::Partition('(')) => ('(', ')'),
            Some(Token::Partition('{')) => ('{', '}'),
            Some(Token::Partition('[')) => ('[', ']'),
            _ => return errf!("log argv number invalid"),
        };
        let subs = self.parse_value_container(open, close, "log argv number invalid")?;
        let inst = match subs.len() {
            2 => LOG1,
            3 => LOG2,
            4 => LOG3,
            5 => LOG4,
            _ => return errf!("log argv number invalid"),
        };
        super::call::build_log_irnode(inst, subs)
    }

    /// WP5 (C-2): the source line of the statement keyword the cursor sits
    /// on, for the opt-in `assert_lines` rewrite. Fails loudly when the
    /// token carries no position: a `require` with a fabricated line would
    /// produce a silently wrong receipt.
    fn statement_line(&self) -> Ret<u32> {
        self.cursor
            .span()
            .map(|s| s.line)
            .filter(|line| *line != 0)
            .ok_or_else(|| {
                "assert-lines: the statement has no source position, so it \
                 cannot be rewritten to `require <line>`"
                    .to_string()
                    .into()
            })
    }

    /// `assert <condition>` — `AST` by default; with the WP5 (C-2)
    /// `assert_lines` switch on, `REQ <source line>, <condition>` so a
    /// failure receipt names the contract's source line.
    fn parse_assert_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        // The `assert` keyword's source line — `Some` ONLY under the WP5
        // `assert_lines` switch (loud error without spans; never fabricate a
        // line). The unlabeled emission below stays byte-identical to the
        // pre-assert-lines law.
        let line = if self.assert_lines {
            Some(self.statement_line()?)
        } else {
            None
        };
        self.cursor.next()?;
        let expr = self.parse_required_item()?;
        if !expr.hasretval() {
            return errf!("assert arguments must be expressions with return values");
        }
        Ok(match line {
            Some(line) => Box::new(IRNodeDouble {
                hrtv: false,
                inst: Bytecode::REQ,
                subx: push_num(line as u128),
                suby: expr,
            }),
            None => push_single_noret(Bytecode::AST, expr),
        })
    }

    /// `abort` — `ABT` by default; with the WP5 (C-2) `assert_lines` switch
    /// on, `REQ <source line>, false` (an unconditional failure that names
    /// the source line in its receipt).
    fn parse_abort_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        let line = if self.assert_lines {
            Some(self.statement_line()?)
        } else {
            None
        };
        self.cursor.next()?;
        Ok(match line {
            Some(line) => Box::new(IRNodeDouble {
                hrtv: false,
                inst: Bytecode::REQ,
                subx: push_num(line as u128),
                suby: push_inst(Bytecode::PFALSE),
            }),
            None => push_inst_noret(Bytecode::ABT),
        })
    }

    fn parse_single_value_stmt(
        &mut self,
        inst: Bytecode,
        err_msg: &'static str,
    ) -> Ret<Box<dyn IRNode>> {
        let expr = self.parse_required_item()?;
        if !expr.hasretval() {
            return errf!("{}", err_msg);
        }
        Ok(push_single_noret(inst, expr))
    }

    /// `require <errorValue>, <condition>` evaluates both values in source order.
    /// The VM requires a bounded non-Nil scalar error value on either branch.
    fn parse_require_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        let error_value = self.parse_required_item()?;
        if !error_value.hasretval() {
            return errf!("require error value must be an expression with a return value");
        }
        self.cursor
            .expect_partition(',', "require needs ',' between error value and condition")?;
        let cond = self.parse_required_item()?;
        if !cond.hasretval() {
            return errf!("require condition must be an expression with a return value");
        }
        if self.require_as_assert {
            // The size switch drops the error immediate.
            return Ok(push_single_noret(Bytecode::AST, cond));
        }
        Ok(Box::new(IRNodeDouble {
            hrtv: false,
            inst: Bytecode::REQ,
            subx: error_value,
            suby: cond,
        }))
    }

    fn parse_bytecode_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        self.cursor
            .expect_partition('{', "bytecode format invalid")?;
        let mut parts = Vec::new();
        loop {
            match self.cursor.next()? {
                Token::Partition('}') => break,
                Token::Identifier(id) => parts.push(id),
                Token::Bytes(bytes) => parts.push(format!("0x{}", hex::encode(bytes))),
                Token::Integer(n) if n <= u8::MAX as u128 => parts.push(n.to_string()),
                _ => return errf!("bytecode format invalid"),
            }
        }
        let text = parts.join(" ");
        let codes = crate::rt::assemble_bytecode_raw(&text)?;
        let node = IRNodeBytecodes::new(codes).map_err(|e| e.to_string())?;
        Ok(Box::new(node))
    }
}
