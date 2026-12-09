use super::*;

impl Syntax {
    /// DEF-h11-1: the recursion budget of the recursive-descent parser.
    /// Every syntactic nesting level enters through here (statement blocks,
    /// `(..)` groups, index keys, container elements, assign RHS); past
    /// `MAX_PARSE_DEPTH` the parse answers a located, directed error instead
    /// of overflowing the stack (SIGABRT — an uncatchable abort).
    pub(super) fn parse_item(&mut self) -> Ret<Option<Box<dyn IRNode>>> {
        self.mode.parse_depth += 1;
        if self.mode.parse_depth > MAX_PARSE_DEPTH {
            self.mode.parse_depth -= 1;
            return Err(self.err_here(format!(
                "source nests deeper than the parser depth cap of {MAX_PARSE_DEPTH} levels \
                 (parentheses, index chains, containers, nested blocks and chained \
                 assignments all count) — flatten it, e.g. bind intermediate values \
                 to locals"
            )));
        }
        let res = self.parse_item_nested();
        self.mode.parse_depth -= 1;
        res
    }

    fn parse_item_nested(&mut self) -> Ret<Option<Box<dyn IRNode>>> {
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
                            if let Some(expected) = self.splice_ret_container.clone() {
                                self.check_container_assign(
                                    &expected,
                                    value.as_ref(),
                                    "inline/unit function return",
                                    false,
                                )?;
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
                    if let Some(expected) = self.splice_ret_container.clone() {
                        self.check_container_assign(
                            &expected,
                            value.as_ref(),
                            "inline/unit function return",
                            false,
                        )?;
                    }
                    return Ok(Some(Box::new(crate::ir::IRNodeSpliceRet {
                        node: value,
                        ctx,
                        early: false,
                    })));
                }
                let value = self.parse_required_item()?;
                if !value.hasretval() {
                    return errf!("return arguments must be expressions with return values");
                }
                // Framed exit guard (plan §8.5/D-S12): the declared return
                // struct validates every return path on demand — a source
                // already proven to be the struct costs zero instructions.
                let value = self.apply_fn_exit_guard(value)?;
                push_single_noret(Bytecode::RET, value)
            }
            Some(Token::Keyword(KwTy::Abort)) => self.parse_abort_stmt()?,
            Some(Token::Keyword(KwTy::End)) => {
                // C2/G7: is this `end` the compiler-appended implicit
                // terminator? `compile_body_with_macros` always pushes the
                // synthesized `end` as the LAST token of the body stream, so
                // "final token" identifies it; a hand-written `end` always
                // has the synthesized one trailing it (and when the body
                // already terminates, the sequence parser skips the
                // synthesized token instead of reaching this arm). Explicit
                // `end` is a LISTED terminating path (plan G7) and never
                // errors here; the implicit one is a fall-through.
                let at_implicit_tail_end = self.cursor.at_final_token();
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
                // C2/G7: a declared-return function may not fall through to
                // the implicit `end` — the frame would exit with no value.
                // Every path must end in `return <value>`, a tail
                // `codecall`, `end`/`abort`/`throw`, or a fully-terminating
                // if/else (those keep `terminated` true upstream, so this
                // arm is exactly the fall-through case). A raw
                // `bytecode { .. }` body is exempt: its opcodes (including
                // the exit `RET`) are the author's own, so there is nothing
                // the compiler can call a fall-through. The `end` below is
                // still emitted for byte stability.
                if at_implicit_tail_end
                    && !self.last_stmt_raw_bytecode
                    && let Some(ret_l1) = self.structs.ret_l1.clone()
                {
                    return Err(self.err_here(format!(
                        "function declares a return type ('{}') but execution falls off \
                         the end of the body: the implicit trailing `end` returns no \
                         value (plan G7/C2) — finish every fall-through path with \
                         `return <value>` (a tail `codecall`, `end`/`abort`/`throw`, \
                         or a fully-terminating if/else also terminates)",
                        expr::l1_desc(&ret_l1)
                    )));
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
                // §7.3.1: a raw identifier binds its name text like a plain
                // identifier (`param { `type` }`).
                Token::Identifier(id) | Token::RawIdentifier(id) => {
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
        let label = maybe!(matches!(kind, SlotKind::Let), "let", "var");
        let name = self.expect_ident_name(&format!("{label} name"))?;
        let explicit_idx = match self.cursor.peek() {
            Some(Token::Identifier(alias)) => Self::parse_slot_alias(alias),
            _ => None,
        };
        if explicit_idx.is_some() {
            self.cursor.next()?;
        }
        // M3-pin × M3-container unified local type annotation (plan §3.2/§3.6/D9):
        // scalars, value-form `Struct`, `ref <Struct>`, flat `list<T>` / `map<K, V>`,
        // and bare dynamic `list` / `map` / `tuple` (returned as `L1Ty::Dynamic`).
        let pinned_ty = if self.cursor.eat_keyword(KwTy::Colon) || self.cursor.eat_partition(':') {
            Some(self.parse_local_type_annotation()?)
        } else {
            None
        };
        let value = if self.cursor.eat_keyword(KwTy::Assign) {
            let expr = self.parse_required_item()?;
            if !expr.hasretval() {
                return errf!(
                    "{} initializer must be expressions with return values; do not use bind/var/let declarations directly",
                    label
                );
            }
            Some(expr)
        } else {
            None
        };
        match (explicit_idx, pinned_ty, value) {
            (idx, pinned, Some(value)) => {
                self.bind_slot_with_value_pinned(name, idx, value, kind, pinned)
            }
            (_, Some(pinned), None) => Err(self.err_here(format!(
                "annotated `{label}` declaration '{name}: {}' must have an initializer \
                 (`{label} {name}: {} = <expr>`; plan §3.2/D11)",
                expr::l1_desc(&pinned),
                expr::l1_desc(&pinned),
            ))),
            (Some(idx), None, None) => self.bind_slot(name, idx, kind),
            _ => errf!("{} statement format invalid", label),
        }
    }

    fn parse_bind_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        let name = self.expect_ident_name("bind name")?;
        self.cursor
            .expect_keyword(KwTy::Assign, "bind statement format invalid")?;
        let expr = self.parse_required_item()?;
        expr.checkretval()?;
        self.bind_macro(name, expr)?;
        Ok(push_empty())
    }

    fn parse_const_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        let name = self.expect_ident_name("const name")?;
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

    /// plan §7.1 (M1 slot decontrol) — the function-body `lib` statement: it
    /// serves ONLY the standalone compile/decompile paths (no unit injection —
    /// a unit's projection comes from its own domain table, never a body-local
    /// line). Slot law is minimal: any u8 0..=255 may be hand-declared;
    /// conflicts are the existing duplicate-name / duplicate-slot checks in
    /// [`Syntax::bind_lib`]. The band conventions survive as language
    /// conventions, not compile-time law: slot 0 is the main-call signer slot
    /// (the explicit-address form `lib X = 0: <contract>` is the standalone
    /// P2SH lockbox link, whose adrlibs table starts at 0 and has no
    /// signer); the injected band 200..=255 is reserved for the harness /
    /// test-frontend declaration rows, 254/255 being the `test`/`main` pair.
    /// See the language documentation entries (reverse registration, slot-0
    /// signalling) for the full conventions.
    fn parse_lib_stmt(&mut self) -> Ret<Box<dyn IRNode>> {
        let name = self.expect_ident_name("lib name")?;
        self.cursor
            .expect_keyword(KwTy::Assign, "lib statement format invalid")?;
        let Token::Integer(idx) = self.cursor.next()? else {
            return errf!("lib statement format invalid");
        };
        if idx > u8::MAX as u128 {
            return errf!("lib statement link index overflow");
        }
        let idx = idx as u8;
        let addr = if self.cursor.eat_keyword(KwTy::Colon) {
            let Token::Address(addr) = self.cursor.next()? else {
                return errf!("lib statement format invalid");
            };
            Some(addr as FieldAddress)
        } else {
            None
        };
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
