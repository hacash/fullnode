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
            let splice_ret_l1 = s.unit_fns[idx]
                .ret_container
                .as_ref()
                .and_then(|c| c.resolve_l1(|n| s.struct_schema(n)));
            let saved_splice_ret = std::mem::replace(&mut s.splice_ret_container, splice_ret_l1);

            let result: Ret<Vec<Box<dyn IRNode>>> = (|| {
                // Parameter bindings: `var __fn_p_n = <arg>` — exactly the node a
                // hand-written `var` statement produces (same slot allocator).
                let mut subs: Vec<Box<dyn IRNode>> = Vec::with_capacity(argvs.len() + 1);
                let fn_param_structs = s.unit_fns[idx].param_structs.clone();
                let fn_param_containers = s.unit_fns[idx].param_containers.clone();
                for (i, (pname, pty)) in fn_params.iter().enumerate() {
                    let new_name = rename.get(pname).cloned().unwrap_or_else(|| pname.clone());
                    let expected_shape = fn_param_structs.get(i).cloned().flatten();
                    let expected_container = fn_param_containers.get(i).cloned().flatten();
                    let arg_l1 = s.l1_of(&*argvs[i]);
                    let mut pinned_container_l1: Option<crate::ir::L1Ty> = None;
                    if let Some(ref shape) = expected_shape {
                        let expected_schema = s.struct_schema(shape.name()).ok_or_else(|| {
                            s.err_here(format!(
                                "inline function '{}': parameter '{}' references unknown struct '{}'",
                                fn_name,
                                pname,
                                shape.name()
                            ))
                        })?;
                        let expected_l1 = shape.to_l1(expected_schema);
                        if !arg_l1.is_known() || !arg_l1.exact_eq(&expected_l1) {
                            return Err(s.err_here(format!(
                                "inline function '{}': parameter '{}' expects {}, got {} \
                                 (plan §3.4/§8.5: splice struct parameters require exact nominal and form match)",
                                fn_name,
                                pname,
                                crate::lang::syntax::expr::l1_desc(&expected_l1),
                                crate::lang::syntax::expr::l1_desc(&arg_l1),
                            )));
                        }
                    } else if let Some(ref cshape) = expected_container {
                        let expected_l1 = cshape
                            .resolve_l1(|n| s.struct_schema(n))
                            .ok_or_else(|| {
                                s.err_here(format!(
                                    "inline function '{}': parameter '{}' references unknown struct in `{}`",
                                    fn_name,
                                    pname,
                                    cshape.desc()
                                ))
                            })?;
                        s.check_container_assign(
                            &expected_l1,
                            argvs[i].as_ref(),
                            &format!("inline function '{fn_name}': parameter '{pname}'"),
                            false,
                        )?;
                        pinned_container_l1 = Some(expected_l1);
                    } else if let Some(vt) = pty
                        && !matches!(vt, ValueTy::Compo | ValueTy::Tuple)
                    {
                        // §3.4 / A5: splice scalar parameters require exact match `≡`
                        // (e.g. `d2(1)` for `x: u64` -> error suggesting `1u64`;
                        // Dynamic/Unknown -> error). Bare `list`/`map`/`tuple`
                        // (`Compo`/`Tuple`) stay dynamic (plan §3.6 D9).
                        let expected_l1 = crate::ir::L1Ty::Scalar(*vt);
                        if !arg_l1.is_known() || !arg_l1.exact_eq(&expected_l1) {
                            return Err(s.err_here(format!(
                                "inline function '{}': parameter '{}' expects '{}', got '{}' \
                                 (plan §3.4/A5: splice call requires exact type match; \
                                 hint: use a typed literal like `1{}` or `as {}`)",
                                fn_name,
                                pname,
                                vt.name(),
                                crate::lang::syntax::expr::l1_desc(&arg_l1),
                                vt.name(),
                                vt.name(),
                            )));
                        }
                    }
                    let put =
                        s.bind_slot_with_value(new_name.clone(), None, argvs[i].clone(), SlotKind::Var)?;
                    // Pin the parameter slot's L1 type from the declared struct,
                    // flat container shape, or scalar type (priority: struct ->
                    // container -> scalar; bare Compo/Tuple stays Unknown).
                    if let Some(SymbolEntryV2::Slot(slot)) = s.symbols.get(&new_name) {
                        let slot = *slot;
                        if let Some(ref shape) = expected_shape
                            && let Some(schema) = s.struct_schema(shape.name())
                        {
                            s.slot_tys.insert(slot, shape.to_l1(schema));
                        } else if let Some(cl1) = pinned_container_l1 {
                            s.slot_tys.insert(slot, cl1);
                        } else if let Some(vt) = pty
                            && !matches!(vt, ValueTy::Compo | ValueTy::Tuple)
                        {
                            s.slot_tys.insert(slot, crate::ir::L1Ty::Scalar(*vt));
                        }
                    }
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
            s.splice_ret_container = saved_splice_ret;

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
        let body = Box::new(crate::ir::IRNodeSpliceBody {
            subs,
            inst,
            ctx: splice_ctx,
            tail_get,
        });
        // M2-core / M3-container L1 sideband (plan §3.4/§3.6 splice track):
        // the callee's declared return struct or flat container types the
        // splice's value (pure compile-time sideband, zero bytes).
        if let Some(shape) = &self.unit_fns[idx].ret_struct
            && let Some(schema) = self.struct_schema(shape.name())
        {
            let hrtv = body.hasretval();
            return Ok(Box::new(crate::ir::IRNodeTyped {
                hrtv,
                node: body,
                l1: shape.to_l1(schema),
            }));
        }
        if let Some(cshape) = &self.unit_fns[idx].ret_container
            && let Some(ret_l1) = cshape.resolve_l1(|n| self.struct_schema(n))
        {
            let hrtv = body.hasretval();
            return Ok(Box::new(crate::ir::IRNodeTyped {
                hrtv,
                node: body,
                l1: ret_l1,
            }));
        }
        if let Some(vt) = self.unit_fns[idx].ret_ty
            && !matches!(vt, ValueTy::Compo | ValueTy::Tuple)
        {
            let hrtv = body.hasretval();
            return Ok(Box::new(crate::ir::IRNodeTyped {
                hrtv,
                node: body,
                l1: crate::ir::L1Ty::Scalar(vt),
            }));
        }
        Ok(body)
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
                        if let Some(expected) = s.splice_ret_container.clone() {
                            s.check_container_assign(
                                &expected,
                                value.as_ref(),
                                "inline/unit function return",
                                false,
                            )?;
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
                // §7.3.1: a raw identifier binding name is hygiene-renamed
                // like a plain one (the name TEXT is what binds).
                if let Some(n) = tokens.get(i + 1).and_then(|t| t.ident_text())
                    && !start_with_char(n, '$')
                {
                    names.insert(n.to_string());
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
                            Token::Identifier(n) | Token::RawIdentifier(n) => {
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

/// Apply the hygienic rename to the body tokens. Only renameable variable
/// references are rewritten ([`hygienic_keep_positions`] decides what stays);
/// §7.3.1: a raw identifier reference renames to the fresh plain name
/// (generated names are never keywords), while a kept raw token (selector or
/// field name) keeps its raw spelling.
fn rename_tokens(tokens: &[Token], map: &HashMap<String, String>) -> Vec<Token> {
    let keep = hygienic_keep_positions(tokens);
    tokens
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let name = match t {
                Token::Identifier(n) | Token::RawIdentifier(n) => Some(n),
                _ => None,
            };
            match name {
                Some(n) if !keep.contains(&i) => match map.get(n) {
                    Some(m) => Token::Identifier(m.clone()),
                    None => t.clone(),
                },
                _ => t.clone(),
            }
        })
        .collect()
}

/// R5 hygiene (plan §8.6 item 5): the identifier positions a hygienic rename
/// must NOT touch. A linear token scan classifies the language's
/// name-versus-reference grammar without a parse tree:
///
/// - selectors and field names directly after `.` (`Lib.fn(..)`, `q.x`) —
///   method/field names belong to their receiver's schema, not to the local
///   namespace;
/// - constructor and struct-declaration field names (`Point { x: e }`,
///   `struct P { x: u64 }`) — the identifier before the pair colon, directly
///   inside a brace a name opened (`{`/`,` at that brace's depth);
/// - identifiers in type positions: `as`/`is` targets, `-> T` return types,
///   `var/let/const x: T` annotation tails, parameter-list `name: T`
///   annotations, and `<...>` container type parameters inside a type tail
///   (kept by the type keywords and balanced angle brackets).
///
/// Everything else binds or references a variable and renames — map keys are
/// variable references (D-S10), so `map { k: v }` renames `k` and `v` alike.
/// A kept `RawIdentifier` stays raw; a renamed one becomes the fresh plain
/// name (§7.3.1). The scan is heuristic where the bare grammar is ambiguous
/// (`if x {` opens a brace a name preceded): the keep-side is deliberately
/// narrow — a missed field-name keep only breaks code that does not parse
/// today, while a wrongly kept variable reference would silently capture a
/// caller local.
pub(crate) fn hygienic_keep_positions(tokens: &[Token]) -> HashSet<usize> {
    use Token::Partition;

    #[derive(Clone, Copy, PartialEq)]
    enum Group {
        /// `(` / `[` — expression grouping; blocks constructor-field and
        /// annotation-colon classification from enclosing braces.
        Barrier,
        /// A block brace (`if c {`, `map { .. }`, plain `{ .. }`).
        BlockBrace,
        /// A brace an identifier opened: `Point { x: 1 }`.
        CtorBrace,
        /// A brace the `struct` keyword's name opened: `struct P { .. }`.
        /// Field colons here start declaration types, not field values.
        StructBrace,
        /// A parameter/argument list of a function-ish declaration
        /// (`function f(a: u64, b: ref Token)`, `define $m($x)`).
        ParamList,
    }

    let fn_modifier = |t: &Token| {
        matches!(
            t,
            Token::Keyword(
                KwTy::External
                    | KwTy::Inline
                    | KwTy::Debug
                    | KwTy::Release
                    | KwTy::Virtual
                    | KwTy::Abstract
                    | KwTy::Edit
                    | KwTy::View
                    | KwTy::Pure
                    | KwTy::Deploy
            )
        )
    };
    let fn_head = |t: &Token| {
        matches!(
            t,
            Token::Keyword(KwTy::Function | KwTy::Define | KwTy::Macro)
        )
    };
    // Keywords that continue a type tail (type heads and the `ref` prefix;
    // scalar type keywords keep `map<K, V>`-style lists classified).
    let type_keyword = |t: &Token| {
        matches!(
            t,
            Token::Keyword(
                KwTy::Ref
                    | KwTy::List
                    | KwTy::Map
                    | KwTy::Tuple
                    | KwTy::Bool
                    | KwTy::U8
                    | KwTy::U16
                    | KwTy::U32
                    | KwTy::U64
                    | KwTy::U128
                    | KwTy::Bytes
                    | KwTy::Address
            )
        )
    };

    let mut keep = HashSet::new();
    let mut groups: Vec<Group> = Vec::new();
    let mut decl_pending = false; // `var`/`let`/`const` seen; next identifier is the binding name
    let mut ann_colon = false; // that identifier seen; its colon starts the annotation type
    let mut type_tail: Option<usize> = None; // Some(angle depth)
    let mut prev_is_dot = false;

    for (i, t) in tokens.iter().enumerate() {
        let prev = if i > 0 { tokens.get(i - 1) } else { None };
        let next = tokens.get(i + 1);
        match t {
            Partition('(') => {
                // Param-list classification: `name(` whose name follows a
                // function-ish head (through modifier keywords).
                let is_param_list =
                    matches!(prev, Some(Token::Identifier(_) | Token::RawIdentifier(_))) && {
                        let mut j = i;
                        // step back over the name
                        j = j.saturating_sub(1);
                        // step back over modifier keywords
                        while j > 0 && fn_modifier(&tokens[j - 1]) {
                            j -= 1;
                        }
                        j > 0 && fn_head(&tokens[j - 1])
                    };
                groups.push(maybe!(is_param_list, Group::ParamList, Group::Barrier));
                type_tail = None;
                ann_colon = false;
            }
            Partition('[') => {
                groups.push(Group::Barrier);
                type_tail = None;
                ann_colon = false;
            }
            Partition('{') => {
                let kind = match prev {
                    Some(Token::Identifier(_) | Token::RawIdentifier(_)) => {
                        // `struct Name {` vs a constructor `Name {`.
                        let decl = i >= 2 && tokens[i - 2] == Token::Keyword(KwTy::Struct);
                        maybe!(decl, Group::StructBrace, Group::CtorBrace)
                    }
                    _ => Group::BlockBrace,
                };
                groups.push(kind);
                type_tail = None;
                ann_colon = false;
            }
            Partition(')' | ']' | '}') => {
                groups.pop();
                type_tail = None;
                ann_colon = false;
            }
            Token::Keyword(KwTy::As | KwTy::Is | KwTy::Arrow) => {
                type_tail = Some(0);
            }
            Token::Keyword(KwTy::Var | KwTy::Let | KwTy::Const) => {
                decl_pending = true;
                ann_colon = false;
                type_tail = None;
            }
            Token::Identifier(_) | Token::RawIdentifier(_) => {
                if prev_is_dot {
                    // Selector or field name after `.`.
                    keep.insert(i);
                } else if let Some(depth) = type_tail {
                    // A type name (struct name in `as T` / `: T` / `-> T` or
                    // inside `list<T>` / `map<K, V>`). Only close the tail at
                    // depth 0 so both `K` and `V` in `map<K, V>` stay kept.
                    keep.insert(i);
                    if depth == 0 {
                        type_tail = None;
                    }
                } else if decl_pending {
                    // The binding name itself renames; its colon (if any)
                    // starts the annotation type. (decl_pending is cleared
                    // for every identifier by the arm-final store below.)
                    ann_colon = true;
                } else if matches!(groups.last(), Some(Group::CtorBrace | Group::StructBrace))
                    && matches!(prev, Some(Partition('{') | Partition(',')))
                    && matches!(next, Some(Token::Keyword(KwTy::Colon)))
                {
                    // Constructor/declaration field name before the pair colon.
                    keep.insert(i);
                }
                decl_pending = false;
            }
            Partition(',') => {
                // Inside a type tail's `<...>` a comma separates type
                // parameters and the tail continues; anywhere else it ends it.
                match type_tail.as_ref() {
                    Some(depth) if *depth > 0 => {}
                    _ => type_tail = None,
                }
                ann_colon = false;
                decl_pending = false;
            }
            Token::Keyword(KwTy::Colon) => {
                if ann_colon
                    || (matches!(groups.last(), Some(Group::ParamList))
                        && matches!(
                            prev,
                            Some(Token::Identifier(_)) | Some(Token::RawIdentifier(_))
                        ))
                    || (matches!(groups.last(), Some(Group::StructBrace))
                        && matches!(
                            prev,
                            Some(Token::Identifier(_)) | Some(Token::RawIdentifier(_))
                        ))
                {
                    type_tail = Some(0);
                }
                ann_colon = false;
            }
            Token::Operator(OpTy::LT) => {
                if let Some(depth) = type_tail.as_mut() {
                    *depth += 1;
                }
            }
            Token::Operator(OpTy::GT) => match type_tail.as_mut() {
                Some(depth) if *depth > 1 => *depth -= 1,
                _ => type_tail = None,
            },
            Token::Operator(OpTy::BSHR) => match type_tail.as_mut() {
                Some(depth) if *depth > 2 => *depth -= 2,
                _ => type_tail = None,
            },
            other => {
                // Any other token ends an annotation/type context unless it
                // continues one (type keywords, `<` above).
                if !type_keyword(other) {
                    type_tail = None;
                }
                ann_colon = false;
                decl_pending = false;
            }
        }
        prev_is_dot = matches!(t, Token::Keyword(KwTy::Dot));
    }
    keep
}

#[cfg(test)]
mod hygiene_keep_t {
    use super::*;

    /// Token helper: `i("x")` identifier, `r("x")` raw identifier, `k(":")`
    /// keyword by source spelling, `p('{')` partition.
    fn i(name: &str) -> Token {
        Token::Identifier(name.into())
    }
    fn r(name: &str) -> Token {
        Token::RawIdentifier(name.into())
    }
    fn k(spelling: &str) -> Token {
        Token::Keyword(KwTy::build(spelling).expect("kw"))
    }
    fn p(c: char) -> Token {
        Token::Partition(c)
    }
    fn o(sym: &str) -> Token {
        Token::Operator(OpTy::build(sym).expect("op"))
    }
    fn keeps(tokens: &[Token]) -> Vec<String> {
        let keep = hygienic_keep_positions(tokens);
        tokens
            .iter()
            .enumerate()
            .filter(|(i, t)| {
                matches!(t, Token::Identifier(_) | Token::RawIdentifier(_)) && keep.contains(i)
            })
            .map(|(_, t)| t.ident_text().unwrap().to_string())
            .collect()
    }
    fn kept_tokens(tokens: &[Token], map: &[(&str, &str)]) -> Vec<Token> {
        let map = map
            .iter()
            .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
            .collect();
        rename_tokens(tokens, &map)
    }

    /// R5: constructor field names keep; the value position renames; map
    /// keys rename (D-S10: keys are variable references).
    #[test]
    fn constructor_field_names_keep_values_and_map_keys_rename() {
        let toks = vec![i("Point"), p('{'), i("x"), k(":"), i("x"), p('}')];
        assert_eq!(keeps(&toks), vec!["x".to_string()], "{toks:?}");
        // `Point` above is the ctor head (kept as a field head), the first
        // `x` is the field name, the second `x` renames.
        let out = kept_tokens(&toks, &[("x", "__f_x_0")]);
        assert_eq!(
            out,
            vec![i("Point"), p('{'), i("x"), k(":"), i("__f_x_0"), p('}')]
        );

        // Map keys are variable references: both rename.
        let map_toks = vec![k("map"), p('{'), i("k"), k(":"), i("v"), p('}')];
        assert!(keeps(&map_toks).is_empty(), "{:?}", keeps(&map_toks));
    }

    /// R5: raw field names keep raw; raw variable references rename to the
    /// fresh plain name (§7.3.1).
    #[test]
    fn raw_field_keeps_raw_reference_renames_plain() {
        let toks = vec![i("Point"), p('{'), i("x"), k(":"), r("x"), p('}')];
        let out = kept_tokens(&toks, &[("x", "__f_x_0")]);
        assert_eq!(
            out,
            vec![i("Point"), p('{'), i("x"), k(":"), i("__f_x_0"), p('}')]
        );
    }

    /// R5: type positions keep — `as`/`is` targets, `-> T`, annotation and
    /// parameter-list annotations, `ref` heads and `<...>` parameters.
    /// Everything variable-position (including the binding names before the
    /// annotation colons) stays renameable.
    #[test]
    fn type_positions_keep() {
        let cases: Vec<(Vec<Token>, Vec<&str>)> = vec![
            (vec![i("x"), k("as"), i("Point")], vec!["Point"]),
            (vec![i("l"), k("as"), k("ref"), i("Point")], vec!["Point"]),
            (vec![i("q"), k("is"), i("Point")], vec!["Point"]),
            (
                vec![k("var"), i("p"), k(":"), i("Point"), k("="), i("p")],
                vec!["Point"],
            ),
            (
                vec![
                    k("let"),
                    i("q"),
                    k(":"),
                    k("ref"),
                    i("Token"),
                    k("="),
                    i("q"),
                ],
                vec!["Token"],
            ),
            (
                vec![
                    k("function"),
                    i("f"),
                    p('('),
                    i("t"),
                    k(":"),
                    k("ref"),
                    i("Token"),
                    p(','),
                    i("n"),
                    k(":"),
                    k("u64"),
                    p(')'),
                    p('{'),
                    i("n"),
                    p('}'),
                ],
                vec!["Token"],
            ),
            (
                vec![i("f"), k("->"), i("Point"), p('{'), i("e"), p('}')],
                vec!["Point"],
            ),
            (
                vec![
                    k("var"),
                    i("m"),
                    k(":"),
                    k("map"),
                    o("<"),
                    k("u64"),
                    p(','),
                    i("Point"),
                    o(">"),
                    k("="),
                    i("m"),
                ],
                vec!["Point"],
            ),
        ];
        for (toks, expect) in &cases {
            assert_eq!(
                keeps(toks),
                expect.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                "tokens {toks:?}"
            );
        }
    }

    /// R5: ternary resistance — a brace a condition identifier opened
    /// (`if x { .. }`) must not leak the field-name keep onto a ternary's
    /// branches, and ternary colons never start a type tail.
    #[test]
    fn ternary_branches_keep_renaming() {
        let toks = vec![
            k("if"),
            i("flag"),
            p('{'),
            i("a"),
            p('?'),
            i("a"),
            k(":"),
            i("b"),
            p('}'),
        ];
        assert!(
            keeps(&toks).is_empty(),
            "condition and branches rename: {toks:?}"
        );
        let toks = vec![
            k("var"),
            i("c"),
            k("="),
            i("x"),
            p('?'),
            i("a"),
            k(":"),
            i("b"),
        ];
        assert!(keeps(&toks).is_empty(), "no keeps: {toks:?}");
    }

    /// R5: declaration braces (`struct P { x: u64 }`) keep field names and
    /// their types; constructor values still rename.
    #[test]
    fn struct_declaration_fields_and_types_keep() {
        let decl = vec![
            k("struct"),
            i("Pair"),
            p('{'),
            i("left"),
            k(":"),
            i("Point"),
            p(','),
            i("right"),
            k(":"),
            k("ref"),
            i("Token"),
            p('}'),
        ];
        assert_eq!(
            keeps(&decl),
            vec![
                "left".to_string(),
                "Point".to_string(),
                "right".to_string(),
                "Token".to_string()
            ],
            "field names and field types keep: {decl:?}"
        );
    }

    /// Existing behavior: selectors after `.` keep; `$` slot aliases and
    /// plain references rename as before.
    #[test]
    fn selectors_keep_references_rename() {
        let toks = vec![
            i("Core"),
            k("."),
            i("c"),
            p('('),
            p(')'),
            i("c"),
            k("="),
            i("c"),
        ];
        let out = kept_tokens(&toks, &[("c", "__m_c_0")]);
        assert_eq!(
            out,
            vec![
                i("Core"),
                k("."),
                i("c"),
                p('('),
                p(')'),
                i("__m_c_0"),
                k("="),
                i("__m_c_0")
            ]
        );
    }
}
