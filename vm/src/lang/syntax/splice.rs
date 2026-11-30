//! WP-C (TESTRT-PLAN §3.2.5): compile-time splice of unit-scope functions.
//!
//! A bare-name call that resolves to a unit function (`function` of the
//! compilation unit or `function inline`) is spliced into the caller: the
//! arguments are evaluated in the caller's context and bound to fresh slots,
//! the callee's body tokens — hygienically renamed, carrying their own spans —
//! are parsed as a block expression right at the call site, and the result is
//! wrapped exactly like a hand-written `{ var p = a .. body }` block
//! (`IRBLOCKR` in expression position, `IRBLOCK` in statement position). The
//! compiled bytes of a spliced call are therefore byte-identical to the
//! hand-written monolithic body — the golden test of WP-C.
//!
//! There is no call frame and no new instruction: a `return e` at the body's
//! top-level tail becomes the block's trailing value; a value-position
//! `return` inside a nested block is the branch/tail value (transparent
//! marker). WP-R6 (REFACTOR-LIST §6) additionally makes a statement-position
//! `return` at any nesting depth legal: it degrades to an early return
//! through the splice exit patch list — `[e][PUT result slot][JMPSL -> block
//! tail]` for a value-position splice (with a tail `[GET slot]` unless the
//! body terminates on every path), `[e][POP][JMPSL]` for a statement-position
//! splice. `end` inside a nested block stays rejected (frame terminator).

use super::*;

/// WP-C: does this subtree terminate the spliced function on every path?
/// True for a `return` marker (transparent value form or WP-R6 early form),
/// for an if/else whose both branches terminate, and for a block/list whose
/// last item terminates. Used by the sequence parsers as an extension of
/// `is_strong_terminator` while a splice is active (a fully-returning
/// if-else "expression" plays the role RET plays in an ordinary body).
pub(super) fn splice_terminates(node: &dyn IRNode) -> bool {
    if node
        .as_any()
        .downcast_ref::<crate::ir::IRNodeSpliceRet>()
        .is_some()
    {
        return true;
    }
    let op: Bytecode = std_mem_transmute!(node.bytecode());
    match op {
        Bytecode::IRIF | Bytecode::IRIFR => node
            .as_any()
            .downcast_ref::<IRNodeTriple>()
            .is_some_and(|ifn| splice_terminates(&*ifn.suby) && splice_terminates(&*ifn.subz)),
        Bytecode::IRBLOCK | Bytecode::IRBLOCKR | Bytecode::IRLIST => node
            .as_any()
            .downcast_ref::<IRNodeArray>()
            .and_then(|arr| arr.subs.last())
            .is_some_and(|last| splice_terminates(&**last)),
        _ => false,
    }
}

/// Splice outcome: callee body nodes, optional exit u8, shared splice ctx.
type SplicedBody = (
    Vec<Box<dyn IRNode>>,
    Option<u8>,
    std::rc::Rc<std::cell::RefCell<crate::ir::SpliceExitCtx>>,
);

impl Syntax {
    /// Splice the unit function `idx` at this call site (the callee name is
    /// already resolved; `(...)` has not been consumed). See the module docs
    /// and PROGRESS-WP-C "implementation blueprint" for the shape contract.
    pub(super) fn splice_unit_fn(&mut self, idx: usize) -> Ret<Box<dyn IRNode>> {
        if self.splicing.iter().any(|n| n == &self.unit_fns[idx].name) {
            let chain = self
                .splicing
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(" -> ");
            return Err(self.err_here(format!(
                "recursive inline splice detected: {chain} -> {} (a unit function cannot \
                 call itself, directly or through other unit functions, by bare name)",
                self.unit_fns[idx].name
            )));
        }

        // Arguments are parsed in the caller's context (call-site scope).
        let argvs = self.parse_value_container('(', ')', "call argv format error")?;
        let params_len = self.unit_fns[idx].params.len();
        if argvs.len() != params_len {
            let name = self.unit_fns[idx].name.clone();
            return Err(self.err_here(format!(
                "unit function '{name}' declares {params_len} parameter(s) but is called \
                 with {} argument(s)",
                argvs.len()
            )));
        }

        // Hygiene: every binding the callee body introduces (params, var/let/
        // const/bind/lib declarations) is renamed to a fresh, deterministic
        // name; free names of the body keep resolving against the unit scope
        // only, so caller locals can never leak in.
        let (fn_name, fn_params, fn_tokens, fn_spans, fn_file) = {
            let f = &self.unit_fns[idx];
            (
                f.name.clone(),
                f.params.clone(),
                f.tokens.clone(),
                f.spans.clone(),
                f.file.clone(),
            )
        };
        let binds = collect_bind_names(&fn_params, &fn_tokens);
        let mut rename: HashMap<String, String> = HashMap::new();
        // Names already taken anywhere visible (caller locals + unit scope +
        // names created by earlier splices): the fresh names must avoid them.
        let mut taken: HashSet<String> = self.symbols.keys().cloned().collect();
        taken.extend(self.unit_scope.keys().cloned());
        for orig in &binds {
            let fresh = fresh_name(&mut self.hygiene, &fn_name, orig, &mut taken);
            taken.insert(fresh.clone());
            rename.insert(orig.clone(), fresh);
        }
        let body_tokens = rename_tokens(&fn_tokens, &rename);
        let body_spans = fn_spans;

        // WP-R7 (REFACTOR-LIST §7): the whole splice is one slot-allocation
        // scope — exit rolls back the parameter slots, the body's top-level
        // locals and the WP-R6 result slot together ("splice exit rolls back as a whole").
        // It wraps the same allocator the hand-written `{ var p = a .. body }`
        // twin uses (parse_group_block), so the golden law "spliced output ==
        // hand-written monolith, byte for byte" holds automatically; a
        // splice-side-only rollback would fork the bytes and is forbidden.
        // Hygiene is untouched: `taken` guards names, the rollback moves slot
        // indices (the callee's own `symbols` view is swapped back whole
        // below, exactly as before WP-R7).
        let spliced: Ret<SplicedBody> = self.with_block_scope(|s| {
            // Splice state: unit-scope symbol view, callee body cursor + file.
            let saved_symbols = std::mem::replace(&mut s.symbols, s.unit_scope.clone());
            let saved_cursor =
                std::mem::replace(&mut s.cursor, Cursor::with_spans(body_tokens, body_spans));
            let saved_file = fn_file.or_else(|| s.source_file.clone());
            let saved_src_file = std::mem::replace(&mut s.source_file, saved_file);
            s.splicing.push(fn_name.clone());
            let was_in_splice = s.mode.in_splice;
            s.mode.in_splice = true;
            // WP-R6: fresh splice exit context for this block — statement-position
            // `return`s inside the body attach to it (degraded early returns).
            let splice_ctx =
                std::rc::Rc::new(std::cell::RefCell::new(crate::ir::SpliceExitCtx::default()));
            let saved_splice_ctx = s.splice_ctx.replace(splice_ctx.clone());

            let result: Ret<Vec<Box<dyn IRNode>>> = (|| {
                // Parameter bindings: `var __fn_p_n = <arg>` — exactly the node a
                // hand-written `var` statement produces (same slot allocator).
                let mut subs: Vec<Box<dyn IRNode>> = Vec::with_capacity(argvs.len() + 1);
                for (i, (pname, _pty)) in fn_params.iter().enumerate() {
                    let new_name = rename.get(pname).cloned().unwrap_or_else(|| pname.clone());
                    let put =
                        s.bind_slot_with_value(new_name, None, argvs[i].clone(), SlotKind::Var)?;
                    subs.push(put);
                }
                let items = s.parse_spliced_body()?;
                subs.extend(items);
                Ok(subs)
            })();

            // Restore the caller's parse state regardless of success.
            s.mode.in_splice = was_in_splice;
            s.splicing.pop();
            s.source_file = saved_src_file;
            s.cursor = saved_cursor;
            s.symbols = saved_symbols;
            s.splice_ctx = saved_splice_ctx;

            let mut subs = result?;
            // Wrap like parse_group_block: keep the trailing value in expression
            // position, discard it in statement position.
            let keep = s.mode.expect_retval;
            // WP-R6 (REFACTOR-LIST §6): decide the early-return degradation mode
            // now that the whole body is parsed. No statement-position early
            // return -> PassThrough -> the emitted bytes are byte-identical to
            // the pre-WP-R6 splice (hard requirement).
            let mut tail_get: Option<u8> = None;
            if splice_ctx.borrow().early_count > 0 {
                if !keep {
                    // Statement-position splice: void exit, no result slot.
                    splice_ctx.borrow_mut().mode = crate::ir::SpliceRetMode::VoidExit;
                } else if subs.last().is_some_and(|l| splice_terminates(&**l)) {
                    // Body terminates on every path: omit the tail GET; the early
                    // returns keep the value on the stack and jump to the block
                    // end (their trailing POP sits after the jump and is skipped).
                    splice_ctx.borrow_mut().mode = crate::ir::SpliceRetMode::StackExit;
                } else {
                    // Value-position splice with a fall-through path: allocate
                    // the hygienic result slot `__<fn>_ret_<n>`, PUT the
                    // fall-through tail value into it, end with `GET slot`.
                    // The splice scope is still the innermost one, so this
                    // binding rolls back with the splice exit (WP-R7).
                    let mut ret_taken: HashSet<String> = s.symbols.keys().cloned().collect();
                    ret_taken.extend(s.unit_scope.keys().cloned());
                    let ret_name = fresh_name(&mut s.hygiene, &fn_name, "ret", &mut ret_taken);
                    let slot = s.local_alloc;
                    s.bind_slot(ret_name, slot, SlotKind::Var)?;
                    splice_ctx.borrow_mut().mode = crate::ir::SpliceRetMode::SlotExit { slot };
                    if let Some(last) = subs.last_mut()
                        && last.hasretval()
                    {
                        let inner = std::mem::replace(last, push_empty());
                        *last = push_single_p1(Bytecode::PUT, slot, inner);
                    }
                    tail_get = Some(slot);
                }
            }
            Ok((subs, tail_get, splice_ctx))
        });

        let (subs, tail_get, splice_ctx) = spliced?;
        // Wrap like parse_group_block: keep the trailing value in expression
        // position, discard it in statement position.
        let keep = self.mode.expect_retval;
        let inst = maybe!(keep, Bytecode::IRBLOCKR, Bytecode::IRBLOCK);
        Ok(Box::new(crate::ir::IRNodeSpliceBody {
            subs,
            inst,
            ctx: splice_ctx,
            tail_get,
        }))
    }

    /// Parse a spliced body's top-level statement sequence (§3.2.5 splice
    /// semantics):
    /// - a tail `return e` becomes the sequence's trailing value `e`
    ///   (followed only by optional redundant `end`s — anything else is
    ///   unreachable code, same as the main language);
    /// - a tail `end` is the natural fall-through (dropped);
    /// - nested-block `return`/`end` never reach here (parse_item rejects
    ///   them while a splice is active);
    /// - other statements parse exactly like a block's statement sequence,
    ///   including the terminal-statement (unreachable code) rules.
    fn parse_spliced_body(&mut self) -> Ret<Vec<Box<dyn IRNode>>> {
        let keep_retval = self.mode.expect_retval;
        self.with_expect_retval(keep_retval, |s| {
            let mut items: Vec<Box<dyn IRNode>> = Vec::new();
            let mut terminated = false;
            loop {
                s.cursor.skip_soft_separators();
                if s.cursor.at_end() {
                    break;
                }
                match s.cursor.peek() {
                    Some(Token::Keyword(KwTy::Return)) if !terminated => {
                        s.cursor.next()?;
                        let value = s.parse_required_item()?;
                        if !value.hasretval() {
                            return errf!(
                                "return arguments must be expressions with return values"
                            );
                        }
                        items.push(value);
                        s.cursor.skip_soft_separators();
                        if matches!(s.cursor.peek(), Some(Token::Keyword(KwTy::End))) {
                            s.cursor.next()?;
                        }
                        if !s.cursor.at_end() {
                            return Err(s.err_here(
                                "unreachable code after 'return' in spliced function body",
                            ));
                        }
                        break;
                    }
                    Some(Token::Keyword(KwTy::End)) if !terminated => {
                        s.cursor.next()?;
                        s.cursor.skip_soft_separators();
                        while matches!(s.cursor.peek(), Some(Token::Keyword(KwTy::End))) {
                            s.cursor.next()?;
                        }
                        if !s.cursor.at_end() {
                            return Err(s.err_here(
                                "unreachable code after 'end' in spliced function body",
                            ));
                        }
                        break;
                    }
                    _ => {}
                }
                if s.try_skip_redundant_terminal_end(terminated) {
                    continue;
                }
                if terminated {
                    return Err(s.err_here("unreachable code after terminal statement"));
                }
                let Some(item) = s.parse_item()? else {
                    break;
                };
                terminated =
                    Self::is_strong_terminator(&*item) || super::splice::splice_terminates(&*item);
                if item.as_any().downcast_ref::<IRNodeEmpty>().is_none() {
                    items.push(item);
                }
            }
            if keep_retval {
                match items.last() {
                    Some(last) if last.hasretval() => {}
                    Some(_) => {
                        return Err(s.err_here("block expression must return a value"));
                    }
                    None => {
                        return Err(s.err_here("block expression cannot be empty"));
                    }
                }
            }
            Ok(items)
        })
    }
}

/// Deterministic hygienic name: `__<fn>_<orig>_<n>` with a per-Syntax
/// counter. The counter never repeats, so two splices of the same function
/// in one body get distinct names; `taken` guards against a user name that
/// already spells like a generated one.
fn fresh_name(counter: &mut usize, fname: &str, orig: &str, taken: &mut HashSet<String>) -> String {
    loop {
        let n = *counter;
        *counter += 1;
        let cand = format!("__{}_{}_{}", fname, orig, n);
        if !taken.contains(&cand) {
            return cand;
        }
    }
}

/// Every binding name the callee body introduces: declared parameters plus
/// the names of `var`/`let`/`const`/`bind`/`lib` statements and `param { .. }`
/// blocks. `$`-prefixed names (macro params, explicit slot aliases) are left
/// alone — they are not hygiene-renamable.
fn collect_bind_names(params: &[(String, Option<ValueTy>)], tokens: &[Token]) -> HashSet<String> {
    let mut names: HashSet<String> = params
        .iter()
        .map(|(n, _)| n.clone())
        .filter(|n| !start_with_char(n, '$'))
        .collect();
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Keyword(KwTy::Var | KwTy::Let | KwTy::Const | KwTy::Bind | KwTy::Lib) => {
                if let Some(Token::Identifier(n)) = tokens.get(i + 1)
                    && !start_with_char(n, '$')
                {
                    names.insert(n.clone());
                }
            }
            Token::Keyword(KwTy::Param) => {
                // `param { a b .. }` — collect the identifiers up to the
                // closing brace.
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(Token::Partition('{'))) {
                    j += 1;
                    while let Some(t) = tokens.get(j) {
                        match t {
                            Token::Partition('}') => break,
                            Token::Identifier(n) => {
                                if !start_with_char(n, '$') {
                                    names.insert(n.clone());
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    names
}

/// Apply the hygienic rename to the body tokens. Only plain identifiers are
/// rewritten; an identifier directly after a `.` (a receiver-call selector:
/// `Lib.name(..)`, `self.name(..)`) is a method name, not a variable
/// reference, and stays. Selectors after `:` / `::` (`Lib:name(..)` view
/// calls) collide grammatically with ternary branch names; the rename wins
/// there because a wrongly renamed selector fails loudly (`not find`) while a
/// missed variable rename would silently capture a caller local.
fn rename_tokens(tokens: &[Token], map: &HashMap<String, String>) -> Vec<Token> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut prev_is_dot = false;
    for t in tokens {
        match t {
            Token::Identifier(n) if !prev_is_dot => match map.get(n) {
                Some(m) => out.push(Token::Identifier(m.clone())),
                None => out.push(Token::Identifier(n.clone())),
            },
            other => out.push(other.clone()),
        }
        prev_is_dot = matches!(t, Token::Keyword(KwTy::Dot));
    }
    out
}
