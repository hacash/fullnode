use super::*;

#[derive(Clone, Copy)]
enum SequenceClose {
    TopLevel,
    Partition(char),
}

#[derive(Clone, Copy)]
enum SequenceMode {
    Values,
    Statements { keep_retval: bool },
}

enum ResolvedSymbol {
    Slot { idx: u8, state: SlotStateV2 },
    Expr(Box<dyn IRNode>),
}

/// A pair of sibling IR subtrees (e.g. both arms of a ternary).
type IRNodePair = (Box<dyn IRNode>, Box<dyn IRNode>);

impl Syntax {
    pub(super) fn with_expect_retval<R>(
        &mut self,
        expect: bool,
        f: impl FnOnce(&mut Self) -> Ret<R>,
    ) -> Ret<R> {
        let prev = self.mode.expect_retval;
        self.mode.expect_retval = expect;
        let res = f(self);
        self.mode.expect_retval = prev;
        res
    }

    pub(super) fn with_ternary_true_branch<R>(
        &mut self,
        enabled: bool,
        f: impl FnOnce(&mut Self) -> Ret<R>,
    ) -> Ret<R> {
        let prev = self.mode.ternary_true_branch;
        self.mode.ternary_true_branch = enabled;
        let res = f(self);
        self.mode.ternary_true_branch = prev;
        res
    }

    pub(super) fn with_loop_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> Ret<R>) -> Ret<R> {
        self.mode.loop_depth += 1;
        let res = f(self);
        self.mode.loop_depth -= 1;
        res
    }

    pub(super) fn build_irlist(subs: Vec<Box<dyn IRNode>>) -> Ret<IRNodeArray> {
        IRNodeArray::from_vec(subs, Bytecode::IRLIST)
    }

    pub(super) fn build_list_node(
        &mut self,
        mut subs: Vec<Box<dyn IRNode>>,
    ) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        let len = subs.len();
        if len == 0 {
            return Ok(push_inst(NEWLIST));
        }
        subs.push(push_num(len as u128));
        subs.push(push_inst(PACKLIST));
        Ok(Box::new(Self::build_irlist(subs)?))
    }

    pub(super) fn build_param_prelude(params: usize, allow_zero: bool) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        match params {
            0 if allow_zero => Ok(push_inst_noret(POP)),
            1 => Ok(push_single_p1(PUT, 0, push_inst(ROLL0))),
            2.. => Ok(push_double(UNPACK, ROLL0, P0)),
            _ => errf!("at least one param required"),
        }
    }

    /// §7.3.1 identifier-position consumption for the statement grammar:
    /// the NAME TEXT of the next token when it is an `Identifier` or a
    /// `RawIdentifier` (backticks stripped). A bare keyword answers the K8
    /// migration hint with the backtick escape spelling; any other token a
    /// plain shape error.
    pub(super) fn expect_ident_name(&mut self, what: &str) -> Ret<String> {
        let token = self.cursor.next()?;
        match token.ident_text() {
            Some(text) => Ok(text.to_string()),
            None => Err(self.err_here(match &token {
                Token::Keyword(_) => {
                    let kw = crate::lang::token_desc(&token);
                    let kw = kw.trim_matches('\'');
                    format!(
                        "expected {what} but got the reserved keyword '{kw}' — keywords \
                         cannot be used as names unescaped; write the name as `{kw}` \
                         (backtick raw identifier, plan §7.3.1) or rename it"
                    )
                }
                _ => format!("{what} format invalid"),
            })),
        }
    }

    pub(super) fn parse_slot_alias(name: &str) -> Option<u8> {
        if !start_with_char(name, '$') {
            return None;
        }
        name.trim_start_matches('$').parse::<u8>().ok()
    }

    fn slot_meta(&self, idx: u8) -> Ret<SlotStateV2> {
        if let Some(state) = self.slots.get(&idx) {
            return Ok(*state);
        }
        // Decompiled source without source-map metadata can refer to raw `$n` slots.
        // Those slots may appear without an explicit local declaration and must stay writable.
        let _ = idx;
        Ok(SlotStateV2 { mutable: true })
    }

    pub(super) fn bind_slot(
        &mut self,
        name: String,
        idx: u8,
        kind: SlotKind,
    ) -> Ret<Box<dyn IRNode>> {
        self.reserve_slot(idx)?;
        if idx >= self.local_alloc {
            if idx == u8::MAX {
                return Err(self.err_here(format!("slot {idx} exceeds limit (max slot index 255)")));
            }
            self.local_alloc = idx + 1;
        }
        // WP-R7: the frame size (ALLOC para) tracks the high-water mark of
        // the cursor, never rolls back — see `finalize_alloc`.
        if self.local_alloc > self.local_max {
            self.local_max = self.local_alloc;
        }
        self.register_slot_symbol(name.clone(), idx)?;
        self.slots.insert(
            idx,
            SlotStateV2 {
                mutable: !matches!(kind, SlotKind::Let),
            },
        );
        self.emit.source_map.register_slot(idx, name.clone())?;
        // WP-R7: record the binding in the innermost open block scope so the
        // block exit rolls it back (index freed, name out of scope). Only
        // successful registrations are recorded; binds at body top level
        // (no open scope) never roll back.
        if let Some(scope) = self.scopes.last_mut() {
            scope.bound.push((name, idx));
        }
        Ok(push_empty())
    }

    pub(super) fn bind_slot_with_value(
        &mut self,
        name: String,
        idx: Option<u8>,
        value: Box<dyn IRNode>,
        kind: SlotKind,
    ) -> Ret<Box<dyn IRNode>> {
        self.bind_slot_with_value_pinned(name, idx, value, kind, None)
    }

    pub(super) fn bind_slot_with_value_pinned(
        &mut self,
        name: String,
        idx: Option<u8>,
        value: Box<dyn IRNode>,
        kind: SlotKind,
        pinned: Option<crate::ir::L1Ty>,
    ) -> Ret<Box<dyn IRNode>> {
        // Compute RHS L1 type before binding the new slot (zero-byte check).
        let rhs_l1 = self.l1_of(value.as_ref());
        if let Some(ref target) = pinned {
            let label = maybe!(matches!(kind, SlotKind::Let), "let", "var");
            let site = format!("`{label} {name}: {}`", expr::l1_desc(target));
            if target.is_container() {
                // M3-pin × M3-container (plan §3.2/§3.6 D9): exact container
                // check (element/key literal checking, empty-container typing,
                // no covariance, reject Dynamic/Unknown sources), zero bytes.
                self.check_container_assign(target, value.as_ref(), &site, false)?;
            } else if target.is_known() {
                self.check_pinned_exact(&site, target, &rhs_l1)?;
            }
        }
        // `var $n = value` (decompiled, no sourcemap) has no second `$n`
        // token; the name itself is the slot alias and must bind that index
        // rather than `local_alloc`.
        let idx = idx
            .or_else(|| Self::parse_slot_alias(&name))
            .unwrap_or(self.local_alloc);
        self.bind_slot(name, idx, kind)?;
        // L2 pinned contract (plan §3.2/D3): pure compile-time zero-byte lock.
        // Bare dynamic container annotations (`var x: list = ..` / `map` /
        // `tuple`, represented as `L1Ty::Dynamic`) stay unpinned & Dynamic.
        if let Some(target) = pinned {
            if target.is_known() {
                self.set_slot_pinned(idx, target.clone());
                self.set_slot_ty(idx, target);
            } else {
                self.set_slot_ty(idx, crate::ir::L1Ty::Dynamic);
            }
        } else if !matches!(rhs_l1, crate::ir::L1Ty::Unknown) {
            // M2/M3 L1 sideband (plan §3.2): an initializer's known type
            // becomes the unannotated slot's `known`.
            self.set_slot_ty(idx, rhs_l1);
        }
        Ok(push_single_p1(Bytecode::PUT, idx, value))
    }

    /// Plan §3.2/D3 exact `≡` check for L2 pinned local initialization and
    /// assignment: RHS must be statically known and match `target` exactly
    /// (width, nominal struct identity, value vs ref form); Dynamic/Unknown is
    /// a compile error. Never emits any bytecode.
    fn check_pinned_exact(
        &self,
        site: &str,
        target: &crate::ir::L1Ty,
        rhs: &crate::ir::L1Ty,
    ) -> Rerr {
        if rhs.is_known() && rhs.exact_eq(target) {
            return Ok(());
        }
        let target_desc = expr::l1_desc(target);
        let rhs_desc = expr::l1_desc(rhs);
        let hint = match target {
            crate::ir::L1Ty::Scalar(t) if t.is_uint() => format!(
                "write the literal in the target width (e.g. `1{}`) or cast explicitly with `as {}`",
                expr::width_hint(target),
                target_desc
            ),
            _ => format!("convert explicitly with `as {}`", target_desc),
        };
        if !rhs.is_known() {
            return Err(self.err_here(format!(
                "{site} requires an exact type match (plan §3.2/D3): expected '{target_desc}', \
                 got {rhs_desc} value; hint: {hint}"
            )));
        }
        let form_note = match (target, rhs) {
            (crate::ir::L1Ty::Struct(_), crate::ir::L1Ty::RefStruct(_))
            | (crate::ir::L1Ty::RefStruct(_), crate::ir::L1Ty::Struct(_)) => {
                " (value and reference struct forms are distinct)"
            }
            _ => "",
        };
        Err(self.err_here(format!(
            "{site} requires an exact type match (plan §3.2/D3): expected '{target_desc}', \
             got '{rhs_desc}'{form_note}; hint: {hint}"
        )))
    }

    fn register_slot_symbol(&mut self, name: String, idx: u8) -> Rerr {
        if self.symbols.contains_key(&name) {
            return Err(self.err_here(format!(
                "symbol '{}' already bound; hint: rename the variable or drop the earlier binding",
                name
            )));
        }
        self.symbols.insert(name, SymbolEntryV2::Slot(idx));
        Ok(())
    }

    pub(super) fn register_bind_symbol(&mut self, name: String, entry: SymbolEntryV2) -> Rerr {
        if self.symbols.contains_key(&name) {
            return Err(self.err_here(format!(
                "symbol '{}' already bound; hint: rename the variable or drop the earlier binding",
                name
            )));
        }
        self.symbols.insert(name, entry);
        Ok(())
    }

    pub(super) fn register_const_symbol(&mut self, name: String, node: Box<dyn IRNode>) -> Rerr {
        self.register_bind_symbol(name, SymbolEntryV2::Const(node))
    }

    pub(super) fn bind_macro(&mut self, name: String, node: Box<dyn IRNode>) -> Rerr {
        self.register_bind_symbol(name, SymbolEntryV2::Bind(node))
    }

    pub(super) fn reserve_slot(&mut self, idx: u8) -> Rerr {
        if self.slot_used.contains(&idx) {
            return errf!("slot {} already bound", idx);
        }
        self.slot_used.insert(idx);
        Ok(())
    }

    fn resolve_symbol(&self, name: &str) -> Ret<ResolvedSymbol> {
        if let Some(idx) = Self::parse_slot_alias(name) {
            return Ok(ResolvedSymbol::Slot {
                idx,
                state: SlotStateV2 { mutable: true },
            });
        }
        match self.symbols.get(name) {
            Some(SymbolEntryV2::Slot(idx)) => Ok(ResolvedSymbol::Slot {
                idx: *idx,
                state: self.slot_meta(*idx)?,
            }),
            Some(SymbolEntryV2::Bind(node)) => Ok(ResolvedSymbol::Expr(clone_box(node.as_ref()))),
            Some(SymbolEntryV2::Const(node)) => {
                // C8 (plan §C8): a CONST reference rides the
                // read-only-variable marker: byte-transparent at emission, but
                // the constant-folder treats it as a non-fold participant
                // (plan §C8 task 1: folding happens between bare literals
                // only) and the C9 emitter reads each marker as one value-slot
                // region. One marker per reference — hence the clone + wrap
                // HERE, the single resolution point for every body position
                // (value positions, spliced inline bodies via the unit_scope
                // symbol swap — they all resolve through this match).
                // A `bind` macro splice (arm above) stays raw: it is a
                // parse-time alias, not a constant.
                // C9 wire-A (plan task 2): the marker carries the slot name
                // (region labeling) and THIS resolution is the front-end
                // reference-count point — one tally per resolution, frozen
                // per body by the emission window (compile.rs).
                let name_arc: std::sync::Arc<str> = std::sync::Arc::from(name);
                crate::ir::c9_note_const_ref(&name_arc);
                Ok(ResolvedSymbol::Expr(crate::ir::push_const_ref(
                    clone_box(node.as_ref()),
                    name_arc,
                )))
            }
            // WP-C (§3.2.3): a unit function in a value position is a
            // type-position error — functions have no value; call the name
            // (which splices) instead. Never falls through to anything else.
            Some(SymbolEntryV2::UnitFn(_)) => Err(self.err_here(format!(
                "not a value: '{name}' is a function of this unit; call it as {name}(..) \
                 (a bare-name call splices its body here)",
            ))),
            None => Err(self.err_here(format!("not found: {name}"))),
        }
    }

    pub(super) fn link_symbol(&self, name: &str) -> Ret<Box<dyn IRNode>> {
        match self.resolve_symbol(name)? {
            ResolvedSymbol::Slot { idx, .. } => Ok(push_local_get(idx, name.to_string())),
            ResolvedSymbol::Expr(node) => Ok(node),
        }
    }

    fn resolve_lvalue_slot(&self, name: &str) -> Ret<(u8, bool)> {
        match self.resolve_symbol(name)? {
            ResolvedSymbol::Slot { idx, state } => Ok((idx, state.mutable)),
            ResolvedSymbol::Expr(_) => errf!("cannot assign to non-slot symbol '{}'", name),
        }
    }

    pub(super) fn save_local(
        &mut self,
        name: &str,
        value: Box<dyn IRNode>,
    ) -> Ret<Box<dyn IRNode>> {
        let (idx, mutable) = self.resolve_lvalue_slot(name)?;
        if !mutable {
            return Err(self.err_here(format!(
                "cannot assign to immutable symbol '{}'; hint: declare it with `var` to make it mutable",
                name
            )));
        }
        let l1 = self.l1_of(value.as_ref());
        if let Some(pinned) = self.slot_pinned(idx) {
            // Plan §3.2/D3 + §3.6/D9: re-assigning a pinned local requires
            // exact `S ≡ T` (containers use `check_container_assign` so empty/
            // non-empty literals and no-covariance rules apply uniformly; zero bytes).
            let site = format!("assignment to `{name}: {}`", expr::l1_desc(&pinned));
            if pinned.is_container() {
                self.check_container_assign(&pinned, value.as_ref(), &site, false)?;
            } else {
                self.check_pinned_exact(&site, &pinned, &l1)?;
            }
        } else {
            // Plan §3.2: unannotated locals allow heterogeneous re-assignment
            // in straight-line flow; unconditionally update `known` (so an
            // unknown/dynamic RHS clears any stale prior type).
            self.set_slot_ty(idx, l1);
        }
        self.emit.source_map.mark_slot_mutated(idx);
        Ok(push_single_p1(Bytecode::PUT, idx, value))
    }

    pub(super) fn assign_local(
        &mut self,
        name: &str,
        value: Box<dyn IRNode>,
        op: Token,
    ) -> Ret<Box<dyn IRNode>> {
        use Bytecode::*;
        use KwTy::*;
        let (idx, mutable) = self.resolve_lvalue_slot(name)?;
        if !mutable {
            return Err(self.err_here(format!(
                "cannot assign to immutable symbol '{}'; hint: declare it with `var` to make it mutable",
                name
            )));
        }
        let (lxop, inst, op_sym) = match op {
            Token::Keyword(AsgAdd) => (LxOp::Add, ADD, "+"),
            Token::Keyword(AsgSub) => (LxOp::Sub, SUB, "-"),
            Token::Keyword(AsgMul) => (LxOp::Mul, MUL, "*"),
            Token::Keyword(AsgDiv) => (LxOp::Div, DIV, "/"),
            _ => return errf!("assign statement format invalid"),
        };
        let value_l1 = self.l1_of(value.as_ref());
        if let Some(pinned) = self.slot_pinned(idx) {
            // Plan §3.2/D3/D4: compound assignment `x op= v` on a pinned local
            // computes R = op(T, S_v) and requires `R ≡ T` (zero bytes).
            let Some(a) = pinned.scalar().filter(|t| t.is_uint()) else {
                return Err(self.err_here(format!(
                    "compound assignment `{name} {op_sym}= ..` needs a uint target (plan §3.2/§3.8): \
                     '{name}' is pinned as '{}', which does not support arithmetic",
                    expr::l1_desc(&pinned)
                )));
            };
            if !value_l1.is_known() {
                return Err(self.err_here(format!(
                    "compound assignment `{name} {op_sym}= ..` on pinned '{}' cannot verify exact \
                     result width from {} right-hand side (plan §3.2/D3-D4); hint: cast explicitly \
                     with `as {}`",
                    a.name(),
                    expr::l1_desc(&value_l1),
                    a.name()
                )));
            }
            let Some(b) = value_l1.scalar().filter(|t| t.is_uint()) else {
                return Err(self.err_here(format!(
                    "compound assignment `{name} {op_sym}= ..` requires a uint right-hand side \
                     (plan §3.2/§3.8): cannot apply '{op_sym}=' to '{}' and '{}'",
                    a.name(),
                    expr::l1_desc(&value_l1)
                )));
            };
            let r_ty = rank_ty_of(uint_rank_of(a).max(uint_rank_of(b)));
            if r_ty != a {
                return Err(self.err_here(format!(
                    "compound assignment to `{name}: {}` must keep its exact pinned width (plan \
                     §3.2/D3-D4): {} {op_sym}= {} widens to '{}', which is not '{}'; hint: write \
                     the right-hand side in '{}' width (e.g. `1{}`) or cast with `as {}`",
                    a.name(),
                    a.name(),
                    b.name(),
                    r_ty.name(),
                    a.name(),
                    a.name(),
                    expr::width_hint(&pinned),
                    a.name()
                )));
            }
        } else {
            // M2/M3 L1 sideband for unannotated locals: `x += v` produces
            // `max(W1, W2)` for uints (D4); if RHS is not known, runtime
            // widening may occur so degrade `known` to Dynamic.
            let cur = self.slot_ty(idx);
            if let Some(a) = cur.scalar().filter(|t| t.is_uint()) {
                if let Some(b) = value_l1.scalar().filter(|t| t.is_uint()) {
                    let wider = uint_rank_of(a).max(uint_rank_of(b));
                    self.set_slot_ty(idx, crate::ir::L1Ty::Scalar(rank_ty_of(wider)));
                } else {
                    self.set_slot_ty(idx, crate::ir::L1Ty::Dynamic);
                }
            }
        }
        self.emit.source_map.mark_slot_mutated(idx);
        if idx < 64 {
            let mark = encode_local_operand_mark(lxop, idx).map_err(Error::from)?;
            return Ok(push_single_p1(XOP, mark, value));
        }
        // No `XOP` encoding above slot 63: read/modify/write explicitly, but
        // still RHS-first like `XOP` (the value is evaluated before the local
        // is read). SWAP has no standalone serializable IR node (multi-output),
        // so the swap rides a fixed, verified raw fragment. It leaves no value
        // (last raw item, hasretval=false), matching `XOP`.
        let raw_codes = crate::lang::compound::local_compound_raw(inst, idx)
            .ok_or_else(|| sys::Error::normal("assign statement format invalid"))?;
        let raw: Box<dyn IRNode> =
            Box::new(IRNodeBytecodes::new(raw_codes.to_vec()).map_err(|e| e.to_string())?);
        Ok(Box::new(Self::build_irlist(vec![value, raw])?))
    }

    pub(super) fn bind_lib(&mut self, name: String, idx: u8, addr: Option<FieldAddress>) -> Rerr {
        if self.libs.contains_key(&name) {
            return errf!("lib '{}' already bound", name);
        }
        if self.libs.values().any(|(bound, _)| *bound == idx) {
            return errf!("lib index {} binding already exists", idx);
        }
        if let Some(addr) = addr
            && !addr.is_contract()
        {
            return errf!(
                "lib address {} is not a contract address",
                addr.to_readable()
            );
        }
        self.libs.insert(name.clone(), (idx, addr));
        self.emit.source_map.register_lib(idx, name, addr)?;
        Ok(())
    }

    pub(super) fn link_lib(&self, name: &str) -> Ret<u8> {
        self.libs
            .get(name)
            .map(|v| v.0)
            .ok_or_else(|| format!("no lib binding '{}' found", name).into())
    }

    fn sequence_expect_retval(mode: SequenceMode) -> bool {
        match mode {
            SequenceMode::Values => true,
            SequenceMode::Statements { keep_retval } => keep_retval,
        }
    }

    fn parse_sequence(
        &mut self,
        close: SequenceClose,
        mode: SequenceMode,
        err_msg: &'static str,
    ) -> Ret<Vec<Box<dyn IRNode>>> {
        self.with_ternary_true_branch(false, |s| {
            s.with_expect_retval(Self::sequence_expect_retval(mode), |s| {
                let mut items = Vec::new();
                let mut terminated = false;
                loop {
                    // Optional soft separators: comma and normalized semicolon.
                    // They only terminate/separate expressions/statements, and carry no count semantics.
                    s.cursor.skip_soft_separators();
                    match close {
                        SequenceClose::TopLevel => {
                            if s.cursor.at_end() {
                                break;
                            }
                        }
                        SequenceClose::Partition(part) => match s.cursor.peek() {
                            Some(Token::Partition(got)) if *got == part => {
                                s.cursor.next()?;
                                break;
                            }
                            Some(Token::Partition('}' | ')' | ']')) => {
                                return errf!("{}", err_msg);
                            }
                            Some(_) => {}
                            None => return errf!("{}", err_msg),
                        },
                    }
                    match mode {
                        SequenceMode::Values => {
                            let Some(item) = s.parse_item()? else {
                                return errf!("{}", err_msg);
                            };
                            item.checkretval()?;
                            items.push(item);
                        }
                        SequenceMode::Statements { .. } => {
                            if s.try_skip_redundant_terminal_end(terminated) {
                                continue;
                            }
                            if terminated {
                                return Err(s.err_here("unreachable code after terminal statement"));
                            }
                            let Some(item) = s.parse_item()? else {
                                return errf!("{}", err_msg);
                            };
                            // WP-C: inside a spliced body a fully-returning
                            // if-else expression terminates the sequence like
                            // RET does in an ordinary body.
                            terminated = Self::is_strong_terminator(&*item)
                                || (s.mode.in_splice && super::splice::splice_terminates(&*item));
                            // C2/G7 follow-up: remember whether this item was a
                            // raw `bytecode { .. }` body. Such a body carries
                            // the author's own exit opcodes, so a declared-return
                            // function ending on it is not a fall-through (the
                            // appended `end` stays for byte stability).
                            s.last_stmt_raw_bytecode = item
                                .as_any()
                                .downcast_ref::<crate::ir::IRNodeBytecodes>()
                                .is_some();
                            if item.as_any().downcast_ref::<IRNodeEmpty>().is_none() {
                                items.push(item);
                            }
                        }
                    }
                }
                if let SequenceMode::Statements { keep_retval: true } = mode {
                    match items.last() {
                        Some(last) if last.hasretval() => {}
                        Some(_) => return Err(s.err_here("block expression must return a value")),
                        None => return Err(s.err_here("block expression cannot be empty")),
                    }
                }
                Ok(items)
            })
        })
    }

    pub(super) fn parse_top_level_items(&mut self) -> Ret<Vec<Box<dyn IRNode>>> {
        self.parse_sequence(
            SequenceClose::TopLevel,
            SequenceMode::Statements { keep_retval: false },
            "top-level format invalid",
        )
    }

    pub(super) fn parse_value_container(
        &mut self,
        open: char,
        close: char,
        err_msg: &'static str,
    ) -> Ret<Vec<Box<dyn IRNode>>> {
        self.cursor.expect_partition(open, err_msg)?;
        self.parse_sequence(
            SequenceClose::Partition(close),
            SequenceMode::Values,
            err_msg,
        )
    }

    pub(super) fn parse_opened_value_container(
        &mut self,
        close: char,
        err_msg: &'static str,
    ) -> Ret<Vec<Box<dyn IRNode>>> {
        self.parse_sequence(
            SequenceClose::Partition(close),
            SequenceMode::Values,
            err_msg,
        )
    }

    pub(super) fn parse_key_value_container(
        &mut self,
        open: char,
        close: char,
        err_msg: &'static str,
    ) -> Ret<Vec<IRNodePair>> {
        self.cursor.expect_partition(open, err_msg)?;
        self.with_ternary_true_branch(false, |s| {
            s.with_expect_retval(true, |s| {
                let mut pairs = Vec::new();
                loop {
                    s.cursor.skip_soft_separators();
                    match s.cursor.peek() {
                        Some(Token::Partition(got)) if *got == close => {
                            s.cursor.next()?;
                            break;
                        }
                        Some(Token::Partition('}' | ')' | ']')) => {
                            return errf!("{}", err_msg);
                        }
                        Some(_) => {}
                        None => return errf!("{}", err_msg),
                    }
                    // D-S10 (plan §8.9): a map key is an expression. The `:`
                    // after the key is this container's separator, never the
                    // library view-call separator, so the key parses with the
                    // ternary-true-branch flag: `map { k: v }` binds `k` as a
                    // value (a variable reference) instead of dispatching the
                    // selector call `k:v(..)`.
                    let Some(key) = s.with_ternary_true_branch(true, |s| s.parse_item())? else {
                        return errf!("{}", err_msg);
                    };
                    key.checkretval()?;
                    s.cursor.expect_keyword(KwTy::Colon, err_msg)?;
                    let Some(value) = s.parse_item()? else {
                        return errf!("{}", err_msg);
                    };
                    value.checkretval()?;
                    pairs.push((key, value));
                }
                Ok(pairs)
            })
        })
    }

    pub(super) fn parse_group_block(&mut self, keep_retval: bool) -> Ret<IRNodeArray> {
        let close = match self.cursor.next()? {
            Token::Partition('{') => '}',
            Token::Partition('(') => ')',
            Token::Partition('[') => ']',
            _ => return errf!("block format invalid"),
        };
        // WP-R7 (REFACTOR-LIST §7): a group block is a slot-allocation scope
        // — `{}` statement/value blocks, if branches and while bodies all
        // come through here; locals bound inside die at block exit and the
        // slot segment returns to the allocator for sibling reuse.
        self.with_block_scope(|s| {
            let subs = s.parse_sequence(
                SequenceClose::Partition(close),
                SequenceMode::Statements { keep_retval },
                "block format invalid",
            )?;
            IRNodeArray::from_vec(
                subs,
                maybe!(keep_retval, Bytecode::IRBLOCKR, Bytecode::IRBLOCK),
            )
        })
    }

    pub(super) fn parse_required_item(&mut self) -> Ret<Box<dyn IRNode>> {
        self.with_expect_retval(true, |s| match s.parse_item()? {
            Some(item) => Ok(item),
            None => errf!("does not match next syntax node"),
        })
    }

    pub(super) fn try_skip_redundant_terminal_end(&mut self, terminated: bool) -> bool {
        if !terminated {
            return false;
        }
        self.cursor.eat_keyword(KwTy::End)
    }

    pub(super) fn is_strong_terminator(node: &dyn IRNode) -> bool {
        use Bytecode::*;
        if let Some(wrap) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
            return Self::is_strong_terminator(&*wrap.node);
        }
        let op: Bytecode = std_mem_transmute!(node.bytecode());
        match op {
            RET | END | ERR | ABT | CODE_CALL => true,
            IRBLOCK | IRBLOCKR | IRLIST => node
                .as_any()
                .downcast_ref::<IRNodeArray>()
                .and_then(|arr| arr.subs.last())
                .is_some_and(|last| Self::is_strong_terminator(&**last)),
            IRIF | IRIFR => node
                .as_any()
                .downcast_ref::<IRNodeTriple>()
                .is_some_and(|ifn| {
                    Self::is_strong_terminator(&*ifn.suby) && Self::is_strong_terminator(&*ifn.subz)
                }),
            _ => false,
        }
    }
}

/// uint width rank for the L1 sideband (`max(W1, W2)` law, plan D4).
fn uint_rank_of(ty: ValueTy) -> u8 {
    match ty {
        ValueTy::U8 => 1,
        ValueTy::U16 => 2,
        ValueTy::U32 => 3,
        ValueTy::U64 => 4,
        ValueTy::U128 => 5,
        _ => 0,
    }
}

fn rank_ty_of(rank: u8) -> ValueTy {
    match rank {
        1 => ValueTy::U8,
        2 => ValueTy::U16,
        3 => ValueTy::U32,
        4 => ValueTy::U64,
        _ => ValueTy::U128,
    }
}
