use super::*;

enum ArgPackMode {
    Concat,
    Packed,
}

/// What a named selector is called on (T3), for the cross-contract name
/// check. Derived from the call target before the selector token is read.
#[derive(Clone)]
enum CheckTarget {
    /// Short-token call forms (decompiled bodies, `0::sel`) and raw
    /// selectors: no cross-contract check.
    Skip,
    /// `self.x` — this contract only.
    Own,
    /// `this.x` / `upper.x` — this contract plus its parents.
    OwnOrParents,
    /// `super.x` — the parents only.
    Parents,
    /// `LibName.x` — that library's loaded header.
    Lib(String),
}

impl Syntax {
    pub(super) fn parse_free_call(&mut self, id: String) -> Ret<Box<dyn IRNode>> {
        // WP-C (§3.2.3): unified bare-name resolution order at a call site —
        // ① locals → ② unit scope (unit functions ∪ symbols) → ③ native. A
        // hit at ①/② that is not callable is a type-position compile error
        // and never falls through to the native tables (no piercing).
        match self.symbols.get(&id) {
            Some(SymbolEntryV2::Slot(_)) => {
                return Err(self.err_here(format!(
                    "cannot call '{id}': it is a local variable, not a function"
                )));
            }
            Some(SymbolEntryV2::Const(_)) => {
                return Err(self.err_here(format!(
                    "cannot call '{id}': it is a constant, not a function"
                )));
            }
            Some(SymbolEntryV2::Bind(_)) => {
                return Err(self.err_here(format!(
                    "cannot call '{id}': it is a `bind` value, not a function"
                )));
            }
            Some(SymbolEntryV2::UnitFn(idx)) => {
                return self.splice_unit_fn(*idx);
            }
            None => {}
        }
        if self.libs.contains_key(&id) {
            return Err(self.err_here(format!(
                "cannot call '{id}': it is a library binding; call it as {id}.name(..) \
                 (edit), {id}:name(..) (view) or {id}::name(..) (pure)"
            )));
        }

        if let Some((inst, fin_id, argc, hrtv)) = parse_fin_func_spec(&id)? {
            let argvs = self.parse_value_container('(', ')', "call argv format error")?;
            if argvs.len() != argc {
                return errf!(
                    "fin func call argv length must {} but got {}",
                    argc,
                    argvs.len()
                );
            }
            return build_fin_ir_func(inst, fin_id, argvs, hrtv);
        }

        // D-S9 (plan §8.9): the bare-name `tuple(..)` call form is retired —
        // the keyword routes to `parse_tuple_literal` (`tuple { .. }`), and a
        // backtick-escaped `tuple` name resolves like any other identifier
        // (a plain miss here).
        if let Some((_, inst, pms, args, rs)) = pick_ir_func(&id) {
            let argvs = self.parse_value_container('(', ')', "call argv format error")?;
            self.check_struct_base_closure(&id, &argvs)?;
            // C2/G9: builtin parameter slots with a UNIQUE declared type
            // are compile-time checked (e.g. `size`'s buffer slot is
            // `bytes` — `size(1u64)` is a directed error). Multi-type
            // slots stay unchecked.
            self.check_builtin_unique_param_types(&id, &argvs)?;
            // M3-container × M3-track: exact element/key checks and generic L1
            // return propagation (`T`/`V`/`List(T)`/`Map(K, V)`) for typed
            // container builtins. Wrapping in `IRNodeTyped` when `container_ret`
            // is `Some` takes precedence over M3-track's static `builtin_node_l1`
            // table (which handles bare containers and all other builtins).
            let container_ret = self.check_container_ir_func(&id, &argvs)?;
            self.track_special_ir_func(inst, &argvs)?;
            if pms + args != argvs.len() {
                return errf!(
                    "ir func call argv length must {} but got {}",
                    pms + args,
                    argvs.len()
                );
            }
            if rs > 1 {
                return errf!(
                    "ir func '{}' has unsupported multi-value return ({})",
                    id,
                    rs
                );
            }
            let node = build_ir_func(inst, pms, args, rs, argvs)?;
            if let Some(l1) = container_ret {
                return Ok(Box::new(IRNodeTyped {
                    hrtv: node.hasretval(),
                    node,
                    l1,
                }));
            }
            return Ok(node);
        }

        if let Some((idx, _)) = NativeFunc::from_name(&id) {
            let arg_nodes = self.parse_value_container('(', ')', "call argv format error")?;
            let Some(need) = NativeFunc::argv_len(idx) else {
                return errf!(
                    "native func '{}' has no registered argument signature (internal dispatch gap)",
                    id
                );
            };
            if arg_nodes.len() != need {
                return errf!(
                    "native func '{}' requires {} argument(s) but got {}",
                    id,
                    need,
                    arg_nodes.len()
                );
            }
            let pack = NativeFunc::argv_pack(idx).map_err(|e| e.to_string())?;
            let argvs = match pack {
                NativeArgvPack::Packed => pack_call_args(arg_nodes)?,
                NativeArgvPack::Concat => {
                    self.check_no_bare_ref_struct(&arg_nodes)?;
                    concat_func_args(arg_nodes)?
                }
            };
            return Ok(push_single_p1_hr(true, Bytecode::NTFUNC, idx, argvs));
        }

        if let Some((idx, _)) = NativeCtl::from_name(&id) {
            let (num, argvs) = self.parse_call_args(ArgPackMode::Packed)?;
            let Some(need) = NativeCtl::argv_len(idx) else {
                return errf!(
                    "native ctl '{}' has no registered argument signature (internal dispatch gap)",
                    id
                );
            };
            if num != need {
                return errf!(
                    "native ctl '{}' requires {} argument(s) but got {}",
                    id,
                    need,
                    num
                );
            }
            return Ok(push_single_p1_hr(true, Bytecode::NTCTL, idx, argvs));
        }

        if let Some((idx, _)) = NativeEnv::from_name(&id) {
            let (num, _) = self.parse_call_args(ArgPackMode::Concat)?;
            if num != 0 {
                return errf!("native env '{}' takes no arguments but got {}", id, num);
            }
            return Ok(Box::new(IRNodeParam1 {
                hrtv: true,
                inst: Bytecode::NTENV,
                para: idx,
                text: s!(""),
            }));
        }

        if let Some((hrtv, inst, para, arg_len, _)) = pick_action_func(&id) {
            // F9.4 (GAP-7): args are kept as a list until after the lint so
            // bare-literal widths can be checked per position; the emitted
            // node is the same Concat pack `parse_call_args` built before.
            let arg_nodes = self.parse_value_container('(', ')', "call argv format error")?;
            let num = arg_nodes.len();
            if num != arg_len && !(id == "sigset_at_least" && num == 1) {
                return errf!(
                    "action function '{}' argv length must {} but got {}",
                    id,
                    arg_len,
                    num
                );
            }
            if inst.metadata().input == 0 {
                return Ok(Box::new(IRNodeParam1 {
                    hrtv,
                    inst,
                    para,
                    text: s!(""),
                }));
            }
            self.check_no_bare_ref_struct(&arg_nodes)?;
            act_width_lint::warn_action_literal_width(
                &id,
                &arg_nodes,
                self.pos_here(),
                &mut self.emit.warnings,
            );
            let argvs = concat_func_args(arg_nodes)?;
            return Ok(push_single_p1_hr(hrtv, inst, para, argvs));
        }

        // P2-D03 T6: a `$`-prefixed call that survived macro expansion is a
        // macro misuse (undefined name, or a contract-level macro not visible
        // to this body, e.g. the CLI kernel-body path). Diagnose it as such
        // instead of a bare `not found: '$x'` (doc 66 §5 E13).
        if id.starts_with('$') {
            return Err(self.err_here(format!(
                "'{id}' looks like a macro call, but no macro with this name was \
                 expanded in this body; macros are contract-level `define $name(..) \
                 {{ .. }}` declarations expanded before compilation; hint: check \
                 the spelling, define the macro at contract level, or inline the \
                 macro body by hand"
            )));
        }
        // WP-C (§3.2.3): unified miss diagnostic — one message, no per-layer
        // explanation; the position prefix carries file:line:col.
        Err(self.err_here(format!("not found: {id}")))
    }

    fn track_special_ir_func(&mut self, inst: Bytecode, argvs: &[Box<dyn IRNode>]) -> Rerr {
        if inst != Bytecode::ALLOC || argvs.len() != 1 {
            return Ok(());
        }
        let Some(value) = Self::extract_literal_value(argvs[0].as_ref())? else {
            return Ok(());
        };
        let n = value.extract_u128()?;
        if n > u8::MAX as u128 {
            return errf!("ir func call param error");
        }
        let slots = n as u8;
        if slots > self.local_alloc {
            self.local_alloc = slots;
        }
        // WP-R7: mirror the cursor bump into the monotonic frame size so a
        // later block-scope rollback can never shrink the ALLOC para below
        // what this explicit `alloc(n)` reserved.
        if self.local_alloc > self.local_max {
            self.local_max = self.local_alloc;
        }
        Ok(())
    }

    /// C2/D8 (plan §8.8): the struct base is closed — the bytes/list/map
    /// base primitives reject a struct-typed receiver at compile time; the
    /// escape is the explicit `p as bytes` / `q as list` (0-instruction
    /// erasures). Runtime-boundary builtins (`storage_*`, log/action paths)
    /// are NOT listed: the value form rides the same-cluster `Bytes`
    /// boundary erasure by design (S9).
    fn check_struct_base_closure(&self, id: &str, argvs: &[Box<dyn IRNode>]) -> Ret<()> {
        const BASE_FIRST_ARG: &[&str] = &[
            "byte",
            "buf_set",
            "buf_cut",
            "buf_left",
            "buf_right",
            "buf_left_drop",
            "buf_right_drop",
            "size",
            "length",
            "keys",
            "values",
            "clear",
            "clone",
            "item_concat",
            "item_get",
            "item_set",
            "insert",
            "remove",
            "has_key",
            "append",
            "take_first",
            "take_last",
            "unpack",
        ];
        if BASE_FIRST_ARG.contains(&id)
            && let Some(first) = argvs.first()
        {
            match self.l1_of(first.as_ref()) {
                crate::ir::L1Ty::Struct(_) => {
                    return Err(self.err_here(format!(
                        "'{id}()' on a struct value: the struct base is closed (plan §8.8 C2/D8) — \
                         reach the bytes/list surface explicitly, e.g. `{id}(p as bytes)`"
                    )));
                }
                crate::ir::L1Ty::RefStruct(_) => {
                    return Err(self.err_here(format!(
                        "'{id}()' on a reference-form struct: the struct base is closed \
                         (plan §8.8 C2/D8) — reach the backing list explicitly with \
                         `{id}(q as list)`, or freeze with `q as bytes`"
                    )));
                }
                _ => {}
            }
        }
        // CN30 (plan §8.5/R5): `storage_*` builtins require scalar values;
        // a reference-form struct is a list (Compo) and must be frozen first.
        if id.starts_with("storage_") {
            for arg in argvs {
                if let crate::ir::L1Ty::RefStruct(s) = self.l1_of(arg.as_ref()) {
                    return Err(self.err_here(format!(
                        "'{id}()' rejects reference-form struct 'ref {}': storage only holds \
                         scalars (plan §8.5 R5/CN30) — freeze first with `q as bytes`",
                        s.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// C2/G9: builtin parameter slots with a UNIQUE declared type are
    /// compile-time checked against the §3.1 same-cluster domain (zero
    /// bytes, every level). The closed bytes buffer base is the table.
    /// Argument POSITIONS follow the source-level signatures, which follow
    /// the stack order the interpreters pop: `size(buf)` / `byte(buf, i)` /
    /// `buf_set(buf, ost, src)` / `buf_cut(buf, ost, len)` consume their
    /// buffer at position 0, while the cut family pops the COUNT first and
    /// peeks the buffer under it — `buf_left(n, buf)` /
    /// `buf_right(n, buf)` / `buf_left_drop(n, buf)` / `buf_right_drop(n,
    /// buf)` carry it at position 1. The count/index slots accept any uint
    /// (multi-type → unchecked, per the G9 law), and the container base
    /// primitives accept several receiver kinds (`length` on
    /// tuple/list/map, `keys`/`values`/… on list/map) → unchecked. A slot
    /// is SKIPPED when the argument is not a known scalar
    /// (Dynamic/Opaque/Unknown, containers, structs — the struct/ref-struct
    /// receivers are already rejected by `check_struct_base_closure`).
    fn check_builtin_unique_param_types(&self, id: &str, argvs: &[Box<dyn IRNode>]) -> Ret<()> {
        const UNIQUE_TYPED_PARAMS: &[(&str, usize, ValueTy)] = &[
            ("size", 0, ValueTy::Bytes),
            ("byte", 0, ValueTy::Bytes),
            ("buf_set", 0, ValueTy::Bytes),
            ("buf_cut", 0, ValueTy::Bytes),
            ("buf_left", 1, ValueTy::Bytes),
            ("buf_right", 1, ValueTy::Bytes),
            ("buf_left_drop", 1, ValueTy::Bytes),
            ("buf_right_drop", 1, ValueTy::Bytes),
        ];
        for (name, pos, ty) in UNIQUE_TYPED_PARAMS {
            if *name != id {
                continue;
            }
            let Some(arg) = argvs.get(*pos) else {
                continue;
            };
            let Some(src) = self.l1_of(arg.as_ref()).scalar() else {
                continue;
            };
            if !same_cluster_scalar(src, *ty) {
                return Err(self.err_here(format!(
                    "'{id}()' argument {} expects '{}', got '{}' (plan G9/C2: builtin \
                     parameters with a unique declared type are checked at compile time; \
                     cast explicitly, e.g. `as {}`)",
                    pos + 1,
                    ty.name(),
                    src.name(),
                    ty.name()
                )));
            }
        }
        Ok(())
    }

    fn check_no_bare_ref_struct(&self, argvs: &[Box<dyn IRNode>]) -> Ret<()> {
        // P6 (plan §8.5): non-frame flattening boundaries (`rv64im`,
        // `ACTION`, Concat-`NTFUNC`) reject bare `ref Struct` — pass
        // explicit `q as bytes` (frozen) or `q as list` (flattening).
        for arg in argvs {
            if let crate::ir::L1Ty::RefStruct(s) = self.l1_of(arg.as_ref()) {
                return Err(self.err_here(format!(
                    "bare reference-form struct 'ref {}' cannot cross a non-frame \
                     flattening boundary (plan §8.5 P6): pass `q as bytes` (frozen) \
                     or `q as list` (explicit flattening)",
                    s.name
                )));
            }
        }
        Ok(())
    }

    fn parse_call_args(&mut self, mode: ArgPackMode) -> Ret<(usize, Box<dyn IRNode>)> {
        let argvs = self.parse_value_container('(', ')', "call argv format error")?;
        if matches!(mode, ArgPackMode::Concat) {
            self.check_no_bare_ref_struct(&argvs)?;
        }
        let len = argvs.len();
        let node = match mode {
            ArgPackMode::Concat => concat_func_args(argvs)?,
            ArgPackMode::Packed => pack_call_args(argvs)?,
        };
        Ok((len, node))
    }

    fn build_call_node(
        &mut self,
        call: CallSpec,
        allow_implicit_nil: bool,
    ) -> Ret<Box<dyn IRNode>> {
        let (argc, argv) =
            if allow_implicit_nil && !matches!(self.cursor.peek(), Some(Token::Partition('('))) {
                (0, push_nil())
            } else {
                let argvs = self.parse_value_container('(', ')', "call argv format error")?;
                self.check_framed_call_args(&call, &argvs)?;
                let len = argvs.len();
                (len, pack_call_args(argvs)?)
            };
        self.check_call_against_declared_shape(&call, argc)?;
        self.check_codecall_return_compat(&call)?;
        let ret_l1 = match &call {
            CallSpec::Invoke {
                target: CallTarget::Self_ | CallTarget::This,
                selector,
                ..
            } => self
                .injected
                .header_checks
                .own_ret_structs
                .get(selector)
                .cloned()
                .and_then(|shape| self.struct_schema(shape.name()).map(|s| shape.to_l1(s)))
                .or_else(|| {
                    self.injected
                        .header_checks
                        .own_ret_containers
                        .get(selector)
                        .and_then(|c| c.resolve_l1(|n| self.struct_schema(n)))
                }),
            _ => self.resolve_call_sig_entry(&call).and_then(|entry| {
                if let Some(crate::rt::HeaderParamTy::Container(c)) = &entry.ret_ty {
                    c.resolve_l1(|n| self.struct_schema(n))
                } else {
                    None
                }
            }),
        };
        let node = match call {
            CallSpec::Invoke { .. } => push_user_invoke(call, argv)?,
            CallSpec::Splice { .. } => push_user_splice(call, argv)?,
        };
        if let Some(l1) = ret_l1 {
            return Ok(Box::new(IRNodeTyped {
                hrtv: node.hasretval(),
                node,
                l1,
            }));
        }
        Ok(node)
    }

    /// Look up the declared `FnShapeEntry` for any framed call target
    /// (`self`, `this`, `upper`, `super`, `lib`, `codecall`).
    fn resolve_call_sig_entry(&self, call: &CallSpec) -> Option<&crate::rt::FnShapeEntry> {
        let hc = &self.injected.header_checks;
        match call {
            CallSpec::Invoke {
                target, selector, ..
            } => match target {
                CallTarget::Self_ => hc.own_funcs.get(selector),
                CallTarget::This | CallTarget::Upper => hc
                    .own_funcs
                    .get(selector)
                    .or_else(|| hc.parent_declaring(*selector).map(|(_, e)| e)),
                CallTarget::Super => hc.parent_declaring(*selector).map(|(_, e)| e),
                CallTarget::Ext(idx) | CallTarget::Use(idx) => {
                    let name = self.lib_name_of_idx(*idx)?;
                    hc.lib_tables.get(name)?.funcs.get(selector)
                }
            },
            CallSpec::Splice { lib, selector } => {
                let name = self.lib_name_of_idx(*lib)?;
                hc.lib_tables.get(name)?.funcs.get(selector)
            }
        }
    }

    /// §3.4 / G8 / A5 / A9: compile-time framed call argument checking against
    /// §3.1 same-cluster conversion domain + cross-contract struct nominal and
    /// layout fingerprint checks. Emits ZERO extra bytecode.
    fn check_framed_call_args(&self, call: &CallSpec, argvs: &[Box<dyn IRNode>]) -> Ret<()> {
        let Some(entry) = self.resolve_call_sig_entry(call) else {
            return Ok(());
        };
        if entry.param_tys.is_empty() {
            return Ok(());
        }
        for (i, arg) in argvs.iter().enumerate() {
            let Some(expected) = entry.param_tys.get(i) else {
                continue;
            };
            // M3-container × M3-track (plan §3.4/§3.6 D9): framed call sites
            // with flat container parameters (`list<T>` / `map<K, V>`) enforce
            // exact container matching BEFORE the `!is_known()` skip so that
            // container literals (`list { 1 }` vs `list { 1u64 }`, empty
            // literals) and Dynamic sources are checked uniformly (zero bytes).
            if let crate::rt::HeaderParamTy::Container(cshape) = expected {
                if let Some(expected_l1) = cshape.resolve_l1(|n| self.struct_schema(n)) {
                    self.check_container_assign(
                        &expected_l1,
                        arg.as_ref(),
                        &format!("call argument {}", i + 1),
                        false,
                    )?;
                } else {
                    let arg_l1 = self.l1_of(arg.as_ref());
                    if arg_l1.is_known() {
                        self.check_same_cluster_param(
                            i + 1,
                            &arg_l1,
                            &crate::rt::HeaderParamTy::Scalar(ValueTy::Compo),
                        )?;
                    }
                }
                continue;
            }
            let arg_l1 = self.l1_of(arg.as_ref());
            if !arg_l1.is_known() {
                // Dynamic / untyped source passes to runtime boundary (§3.4).
                continue;
            }
            self.check_same_cluster_param(i + 1, &arg_l1, expected)?;
            // C2/G8: a literal argument whose VALUE cannot fit the declared
            // parameter width is a compile error (zero bytes, every level).
            // The same-cluster check above already passed — uint→uint
            // narrows at runtime — but a literal too big for the parameter
            // can NEVER succeed, so the failure is hoisted to compile time.
            // Variable narrowing keeps its runtime check (§3.1).
            if let crate::rt::HeaderParamTy::Scalar(dst) = expected
                && dst.is_uint()
                && let Some(value) = Self::extract_literal_value(arg.as_ref())?
                && value.ty().is_uint()
            {
                let n = value.extract_u128()?;
                let max: u128 = match dst {
                    ValueTy::U8 => u8::MAX as u128,
                    ValueTy::U16 => u16::MAX as u128,
                    ValueTy::U32 => u32::MAX as u128,
                    ValueTy::U64 => u64::MAX as u128,
                    _ => u128::MAX,
                };
                if n > max {
                    return Err(self.err_here(format!(
                        "call argument {}: literal {n} overflows the parameter type '{}' \
                         (max {max}) (plan G8/C2: literal argument overflow is a compile \
                         error at the framed boundary; narrow the value or widen the \
                         parameter — variable narrowing stays a runtime check)",
                        i + 1,
                        dst.name()
                    )));
                }
            }
        }
        Ok(())
    }

    /// Check one known argument against a `HeaderParamTy` under §3.1 same-cluster
    /// rules + G8/A9 cross-contract struct nominal & layout fingerprint rules.
    fn check_same_cluster_param(
        &self,
        pos: usize,
        arg_l1: &crate::ir::L1Ty,
        expected: &crate::rt::HeaderParamTy,
    ) -> Ret<()> {
        use crate::ir::L1Ty;
        use crate::rt::{HeaderParamTy, struct_layout_fingerprint};
        match expected {
            HeaderParamTy::Dynamic => Ok(()),
            HeaderParamTy::Scalar(dst) => {
                let ok = match arg_l1 {
                    L1Ty::Scalar(src) => same_cluster_scalar(*src, *dst),
                    L1Ty::Struct(_) => *dst == ValueTy::Bytes,
                    L1Ty::RefStruct(_) => *dst == ValueTy::Compo,
                    L1Ty::List(_) | L1Ty::Map(_, _) => *dst == ValueTy::Compo,
                    L1Ty::Dynamic | L1Ty::Opaque | L1Ty::Unknown => true,
                };
                if ok {
                    Ok(())
                } else {
                    Err(self.err_here(format!(
                        "call argument {pos} expects '{}', got '{}' \
                         (plan §3.1/§3.4: cross-cluster framed call argument; use `as {}`)",
                        dst.name(),
                        crate::lang::syntax::expr::l1_desc(arg_l1),
                        dst.name()
                    )))
                }
            }
            HeaderParamTy::Struct { name, fingerprint } => match arg_l1 {
                L1Ty::Scalar(ValueTy::Bytes) => Ok(()),
                L1Ty::Struct(src) => {
                    if src.name != *name {
                        return Err(self.err_here(format!(
                            "call argument {pos} expects '{}', got '{}' \
                             (plan §8.5/A9: cross-nominal struct mismatch)",
                            name, src.name
                        )));
                    }
                    if let Some(remote_fp) = fingerprint {
                        let local_fp = struct_layout_fingerprint(src);
                        if local_fp != *remote_fp {
                            return Err(self.err_here(format!(
                                "call argument {pos} expects '{}' with matching layout, \
                                 but local struct '{}' has a different layout fingerprint \
                                 (plan G8/A9: same-name struct layout mismatch)",
                                name, src.name
                            )));
                        }
                    }
                    // `fingerprint == None` (legacy header without struct table):
                    // degrade to `Bytes` check (already satisfied by value struct).
                    Ok(())
                }
                _ => Err(self.err_here(format!(
                    "call argument {pos} expects '{}', got '{}' \
                     (plan §8.5/§3.4: nominal and form-distinct struct boundary; use `as {}`)",
                    name,
                    crate::lang::syntax::expr::l1_desc(arg_l1),
                    name
                ))),
            },
            HeaderParamTy::RefStruct { name, fingerprint } => match arg_l1 {
                L1Ty::Scalar(ValueTy::Compo) => Ok(()),
                L1Ty::RefStruct(src) => {
                    if src.name != *name {
                        return Err(self.err_here(format!(
                            "call argument {pos} expects 'ref {}', got 'ref {}' \
                             (plan §8.5/A9: cross-nominal struct mismatch)",
                            name, src.name
                        )));
                    }
                    if let Some(remote_fp) = fingerprint {
                        let local_fp = struct_layout_fingerprint(src);
                        if local_fp != *remote_fp {
                            return Err(self.err_here(format!(
                                "call argument {pos} expects 'ref {}' with matching layout, \
                                 but local struct '{}' has a different layout fingerprint \
                                 (plan G8/A9: same-name struct layout mismatch)",
                                name, src.name
                            )));
                        }
                    }
                    Ok(())
                }
                _ => Err(self.err_here(format!(
                    "call argument {pos} expects 'ref {}', got '{}' \
                     (plan §8.5/§3.4: nominal and form-distinct struct boundary; use `as ref {}`)",
                    name,
                    crate::lang::syntax::expr::l1_desc(arg_l1),
                    name
                ))),
            },
            HeaderParamTy::Container(cshape) => {
                if let Some(expected_l1) = cshape.resolve_l1(|n| self.struct_schema(n)) {
                    if arg_l1.exact_eq(&expected_l1) {
                        Ok(())
                    } else {
                        Err(self.err_here(format!(
                            "call argument {pos} expects `{}`, got `{}` \
                             (plan §3.6 D9: container types require exact match with no covariance)",
                            cshape.desc(),
                            crate::lang::syntax::expr::l1_desc(arg_l1)
                        )))
                    }
                } else {
                    self.check_same_cluster_param(
                        pos,
                        arg_l1,
                        &HeaderParamTy::Scalar(ValueTy::Compo),
                    )
                }
            }
        }
    }

    /// §3.4 / A5: `codecall` (`CallSpec::Splice`) inherits the caller's
    /// `caller_output` in VM (`frame.rs:253-272`). When both the callee's
    /// declared return type and the current caller's return type are known,
    /// check §3.1 same-cluster compatibility.
    fn check_codecall_return_compat(&self, call: &CallSpec) -> Ret<()> {
        let CallSpec::Splice { .. } = call else {
            return Ok(());
        };
        let Some(caller_ret) = self.structs.ret_l1.as_ref() else {
            return Ok(());
        };
        if !caller_ret.is_known() {
            return Ok(());
        }
        let Some(entry) = self.resolve_call_sig_entry(call) else {
            return Ok(());
        };
        let Some(callee_ret) = entry.ret_ty.as_ref() else {
            return Ok(());
        };
        use crate::ir::L1Ty;
        use crate::rt::HeaderParamTy;
        let ok = match (callee_ret, caller_ret) {
            (HeaderParamTy::Dynamic, _) => true,
            (HeaderParamTy::Scalar(s), L1Ty::Scalar(d)) => same_cluster_scalar(*s, *d),
            (HeaderParamTy::Scalar(ValueTy::Bytes), L1Ty::Struct(_)) => true,
            (HeaderParamTy::Scalar(ValueTy::Compo), L1Ty::RefStruct(_)) => true,
            (HeaderParamTy::Scalar(ValueTy::Compo), L1Ty::List(_) | L1Ty::Map(_, _)) => true,
            (HeaderParamTy::Struct { .. }, L1Ty::Scalar(ValueTy::Bytes)) => true,
            (HeaderParamTy::RefStruct { .. }, L1Ty::Scalar(ValueTy::Compo)) => true,
            (HeaderParamTy::Container(_), L1Ty::Scalar(ValueTy::Compo)) => true,
            (HeaderParamTy::Container(c), L1Ty::List(_) | L1Ty::Map(_, _)) => c
                .resolve_l1(|n| self.struct_schema(n))
                .is_some_and(|cl1| cl1.exact_eq(caller_ret)),
            (HeaderParamTy::Struct { name, fingerprint }, L1Ty::Struct(dst)) => {
                name == &dst.name
                    && fingerprint.is_none_or(|fp| fp == crate::rt::struct_layout_fingerprint(dst))
            }
            (HeaderParamTy::RefStruct { name, fingerprint }, L1Ty::RefStruct(dst)) => {
                name == &dst.name
                    && fingerprint.is_none_or(|fp| fp == crate::rt::struct_layout_fingerprint(dst))
            }
            _ => false,
        };
        if !ok {
            return Err(self.err_here(format!(
                "codecall target '{}' return type is incompatible with caller return type '{}' \
                 (plan §3.4/A5: codecall inherits caller_output)",
                entry.name,
                crate::lang::syntax::expr::l1_desc(caller_ret)
            )));
        }
        Ok(())
    }

    /// T3/T4: check a call's argument count against the declaration on the
    /// target the call resolves to. Rules (PLAN T3):
    /// - 2+ declared parameters, or a single typed parameter: the count must
    ///   match (error);
    /// - a single untyped parameter: not checked (binds any call data);
    /// - `()`: compiles but warns — the call data is discarded (T4 wording).
    ///   Targets without a loaded header (or the disabled table on non-contract
    ///   paths) are skipped, so correct contracts never see a false report.
    ///
    /// C2/G3: the ARGUMENT-COUNT check follows the signature table, not the
    /// `--header-check` master switch — check when a signature table exists,
    /// skip when it does not (the
    /// table itself is the "header loaded" evidence; header loading stays
    /// switch-gated). The NAME check (`check_named_fn_on_target`) keeps its
    /// switch gate — it may fabricate "not found" against incomplete
    /// header sets, an argument count never can.
    fn check_call_against_declared_shape(&mut self, call: &CallSpec, argc: usize) -> Ret<()> {
        let CallSpec::Invoke {
            target, selector, ..
        } = call
        else {
            return Ok(()); // splice targets carry no declared shape here
        };
        let hc = &self.injected.header_checks;
        let found: Option<(String, String, FnParamShape)> = match target {
            CallTarget::Self_ => hc
                .own_funcs
                .get(selector)
                .map(|e| ("this contract".to_string(), e.name.clone(), e.shape)),
            CallTarget::Super => hc
                .parent_declaring(*selector)
                .map(|(p, e)| (format!("parent contract '{p}'"), e.name.clone(), e.shape)),
            CallTarget::This | CallTarget::Upper => hc
                .own_funcs
                .get(selector)
                .map(|e| ("this contract".to_string(), e.name.clone(), e.shape))
                .or_else(|| {
                    hc.parent_declaring(*selector)
                        .map(|(p, e)| (format!("parent contract '{p}'"), e.name.clone(), e.shape))
                }),
            CallTarget::Ext(idx) | CallTarget::Use(idx) => {
                let Some(lib) = self.lib_name_of_idx(*idx) else {
                    return Ok(());
                };
                hc.lib_tables
                    .get(lib)
                    .and_then(|t| t.funcs.get(selector))
                    .map(|e| (format!("library '{lib}'"), e.name.clone(), e.shape))
            }
        };
        let Some((where_, name, shape)) = found else {
            return Ok(());
        };
        match shape {
            FnParamShape::Zero => {
                if argc > 0 {
                    let at = self.pos_here();
                    self.emit.warnings.push(format!(
                        "{at}function '{name}' is declared '()' but called with {argc} \
                         argument(s); the call data is discarded"
                    ));
                }
                Ok(())
            }
            FnParamShape::Typed(declared) => {
                if argc != declared {
                    return Err(self.err_here(format!(
                        "function '{name}' on {where_} declares {declared} parameter(s) \
                         but is called with {argc}"
                    )));
                }
                Ok(())
            }
            FnParamShape::Untyped(declared) => {
                // One untyped parameter accepts any call data; several are
                // count-constrained by the UNPACK prelude.
                if declared > 1 && argc != declared {
                    return Err(self.err_here(format!(
                        "function '{name}' on {where_} declares {declared} parameter(s) \
                         but is called with {argc}"
                    )));
                }
                Ok(())
            }
        }
    }

    /// T3: a named selector must resolve on its call target — this contract
    /// (`self.x`), the parents (`super.x`, plus `this.x` / `upper.x`), or
    /// the named library's header (`LibName.x`). `super.x` without any
    /// parent contract is an error outright. Targets whose header is
    /// missing are skipped (no fabricated "not found"); the table is
    /// disabled on every non-contract path.
    fn check_named_fn_on_target(&self, name: &str, target: CheckTarget) -> Rerr {
        let hc = &self.injected.header_checks;
        if !hc.enabled {
            return Ok(());
        }
        let sign = calc_func_sign(name);
        let at = self.pos_here();
        match target {
            CheckTarget::Skip => Ok(()),
            CheckTarget::Own => {
                if !hc.own_funcs.contains_key(&sign) {
                    return errf!(
                        "{at}: function '{name}' not found in this contract (called as self.{name})"
                    );
                }
                Ok(())
            }
            CheckTarget::OwnOrParents => {
                if hc.own_funcs.contains_key(&sign) {
                    return Ok(());
                }
                // Only when every parent's header was loaded can the parent
                // set be trusted to miss the function; a headerless parent
                // could still declare it.
                if hc.parents_complete && !hc.any_parent_declares(sign) {
                    return errf!(
                        "{at}: function '{name}' not found in this contract or its parent contracts"
                    );
                }
                Ok(())
            }
            CheckTarget::Parents => {
                if hc.parents.is_empty() {
                    return errf!(
                        "{at}: super.{name}() but the contract declares no parent contracts \
                         (no inherit)"
                    );
                }
                if hc.parents_complete && !hc.any_parent_declares(sign) {
                    let list = hc.parents.join(", ");
                    return errf!("{at}: function '{name}' not found in parent contracts ({list})");
                }
                Ok(())
            }
            CheckTarget::Lib(lib) => {
                if let Some(table) = hc.lib_tables.get(&lib)
                    && !table.funcs.contains_key(&sign)
                {
                    return errf!(
                        "{at}: function '{name}' not found in library '{lib}' \
                             (header {lib}.fitsh)"
                    );
                }
                Ok(())
            }
        }
    }

    pub(super) fn parse_generic_call_expr(&mut self) -> Ret<Box<dyn IRNode>> {
        let call = self.parse_generic_call_spec()?;
        self.build_call_node(call, false)
    }

    fn parse_generic_call_spec(&mut self) -> Ret<CallSpec> {
        let first = self.cursor.next()?;
        if let Ok(body) = Self::parse_fixed_body_token::<CALL_BODY_WIDTH>(&first, "call body") {
            return decode_call_body(&body).map_err(|e| sys::Error::normal(e.to_string()));
        }
        let effect = Self::parse_call_effect_token(&first, "call effect format invalid")?;
        let head = self.cursor.next()?;
        let (target, selector) =
            self.parse_generic_call_target_selector(head, "call target format invalid")?;
        Ok(CallSpec::invoke(target, effect, selector))
    }

    pub(super) fn parse_codecall_expr(&mut self) -> Ret<Box<dyn IRNode>> {
        let call = self.parse_codecall_spec()?;
        self.build_call_node(call, true)
    }

    fn parse_codecall_spec(&mut self) -> Ret<CallSpec> {
        let first = self.cursor.next()?;
        if let Ok(body) = Self::parse_codecall_body_token(&first) {
            return decode_splice_body(&body).map_err(|e| sys::Error::normal(e.to_string()));
        }
        let (idx, selector) =
            self.parse_codecall_target_selector(first, "codecall target format invalid")?;
        Ok(CallSpec::codecall(idx, selector))
    }

    pub(super) fn parse_ext_receiver_call(
        &mut self,
        err_msg: &'static str,
    ) -> Ret<Box<dyn IRNode>> {
        let call = self.parse_ext_receiver_call_spec(err_msg)?;
        self.build_call_node(call, false)
    }

    fn parse_ext_receiver_call_spec(&mut self, err_msg: &'static str) -> Ret<CallSpec> {
        let idx = self.parse_lib_ctor_index(err_msg)?;
        let (target, effect) = match self.cursor.next()? {
            Token::Keyword(KwTy::Dot) => (CallTarget::Ext(idx), EffectMode::Edit),
            Token::Keyword(KwTy::Colon) => (CallTarget::Ext(idx), EffectMode::View),
            Token::Keyword(KwTy::DColon) => (CallTarget::Use(idx), EffectMode::Pure),
            _ => return errf!("{}", err_msg),
        };
        let selector = self.cursor.next()?;
        let check = self.check_target_of(target);
        let sig = self.parse_call_selector_token(&selector, check)?;
        Ok(CallSpec::invoke(target, effect, sig))
    }

    pub(super) fn parse_identifier_receiver_call(
        &mut self,
        id: String,
        sep: KwTy,
    ) -> Ret<Box<dyn IRNode>> {
        let call = self.parse_identifier_receiver_call_spec(id, sep)?;
        self.build_call_node(call, false)
    }

    fn parse_identifier_receiver_call_spec(&mut self, id: String, sep: KwTy) -> Ret<CallSpec> {
        // T3: the check target follows from the receiver name and separator
        // before the selector is read (`self` / `this` / `upper` / `super`,
        // otherwise the named library).
        let check = match (id.as_str(), sep) {
            ("self", _) => CheckTarget::Own,
            ("this", KwTy::Dot) | ("upper", _) => CheckTarget::OwnOrParents,
            ("super", KwTy::Dot) => CheckTarget::Parents,
            _ => CheckTarget::Lib(id.clone()),
        };
        let selector = self.cursor.next()?;
        let sig = self.parse_call_selector_token(&selector, check)?;
        Ok(match sep {
            KwTy::Dot => match id.as_str() {
                "this" => CallSpec::invoke(CallTarget::This, EffectMode::Edit, sig),
                "self" => CallSpec::invoke(CallTarget::Self_, EffectMode::Edit, sig),
                "upper" => CallSpec::invoke(CallTarget::Upper, EffectMode::Edit, sig),
                "super" => CallSpec::invoke(CallTarget::Super, EffectMode::Edit, sig),
                _ => CallSpec::callext(self.link_lib(&id)?, sig),
            },
            KwTy::Colon | KwTy::DColon => {
                let effect = maybe!(sep == KwTy::DColon, EffectMode::Pure, EffectMode::View);
                match id.as_str() {
                    "self" => CallSpec::invoke(CallTarget::Self_, effect, sig),
                    "upper" => CallSpec::invoke(CallTarget::Upper, effect, sig),
                    "this" | "super" => {
                        return errf!("call expression after identifier format invalid");
                    }
                    _ => {
                        let idx = self.link_lib(&id)?;
                        let target = maybe!(
                            sep == KwTy::DColon,
                            CallTarget::Use(idx),
                            CallTarget::Ext(idx)
                        );
                        CallSpec::invoke(target, effect, sig)
                    }
                }
            }
            _ => never!(),
        })
    }

    /// Map a resolved call target to its T3 check target (library indexes
    /// resolve back to the bound name; unknown targets skip the check).
    fn check_target_of(&self, target: CallTarget) -> CheckTarget {
        match target {
            CallTarget::Self_ => CheckTarget::Own,
            CallTarget::This | CallTarget::Upper => CheckTarget::OwnOrParents,
            CallTarget::Super => CheckTarget::Parents,
            CallTarget::Ext(idx) | CallTarget::Use(idx) => match self.lib_name_of_idx(idx) {
                Some(name) => CheckTarget::Lib(name.to_string()),
                None => CheckTarget::Skip,
            },
        }
    }

    fn parse_call_selector_token(&mut self, token: &Token, check: CheckTarget) -> Ret<[u8; 4]> {
        match token {
            Token::Identifier(name) => self.parse_named_selector(name, check),
            // §7.3.1: a raw identifier in the selector position names the
            // same text an identifier would — ``self.`release`(..)`` and
            // ``self.`view`(..)`` produce the identical selector bytes.
            Token::RawIdentifier(name) => self.parse_named_selector(name, check),
            // TESTRT WP-H H1: a keyword in the method position (`test.view(..)`,
            // `test.deploy(..)`, `test.log(..)` — the §3.4.6 hook spellings) is a
            // named selector like any identifier. Keywords can never be declared
            // function names, so this only opens injected-lib method spellings
            // that were a hard parse error before — no existing program changes
            // meaning. (§9.13① keeps this pass-through; the spelling uses the
            // keyword's SOURCE text — `Self_` was misspelled "self_" before.)
            Token::Keyword(k) => {
                let name = crate::lang::kw_source_spelling(*k);
                self.parse_named_selector(&name, check)
            }
            _ => Self::parse_raw_selector_token(token),
        }
    }

    fn parse_named_selector(&mut self, name: &str, check: CheckTarget) -> Ret<[u8; 4]> {
        if Self::is_ambiguous_hex_selector_ident(name) {
            return errf!(
                "ambiguous selector '{}', use 0x{} for raw selector",
                name,
                name
            );
        }
        let sig = calc_func_sign(name);
        self.emit.source_map.register_func(sig, name.to_string())?;
        // T3: the function must exist on the target it is called on.
        self.check_named_fn_on_target(name, check)?;
        Ok(sig)
    }

    fn is_ambiguous_hex_selector_ident(name: &str) -> bool {
        name.len() == 8 && name.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn parse_raw_selector_token(token: &Token) -> Ret<[u8; 4]> {
        match token {
            Token::Bytes(bytes) if bytes.len() == 4 => bytes
                .as_slice()
                .try_into()
                .map_err(|_| "function signature must be 4 bytes".into()),
            Token::Integer(n) if *n <= u32::MAX as u128 => Ok((*n as u32).to_be_bytes()),
            Token::Bytes(..) => errf!("function signature bytes must be exactly 4 bytes"),
            _ => {
                errf!("function signature must be function name, decimal <u32>, or 4-byte literal")
            }
        }
    }

    fn parse_fixed_body_token<const N: usize>(token: &Token, label: &str) -> Ret<[u8; N]> {
        match token {
            Token::Bytes(bytes) if bytes.len() == N => bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("{} must be fixed width", label).into()),
            Token::Bytes(..) => errf!("{} must be {} bytes", label, N),
            _ => errf!("{} must be {}-byte literal", label, N),
        }
    }

    fn parse_codecall_body_token(token: &Token) -> Ret<[u8; SPLICE_BODY_WIDTH]> {
        Self::parse_fixed_body_token(token, "codecall body")
    }

    fn parse_lib_index_token(token: &Token) -> Ret<u8> {
        let Token::Integer(n) = token else {
            return errf!("call index must be an integer");
        };
        if *n > u8::MAX as u128 {
            return errf!("call index overflow");
        }
        Ok(*n as u8)
    }

    fn parse_lib_ctor_index(&mut self, err_msg: &'static str) -> Ret<u8> {
        self.cursor.expect_partition('(', err_msg)?;
        let token = self.cursor.next()?;
        let idx = Self::parse_lib_index_token(&token)?;
        self.cursor.expect_partition(')', err_msg)?;
        Ok(idx)
    }

    fn parse_call_effect_token(token: &Token, err_msg: &'static str) -> Ret<EffectMode> {
        match token {
            Token::Keyword(KwTy::Edit) => Ok(EffectMode::Edit),
            Token::Keyword(KwTy::View) => Ok(EffectMode::View),
            Token::Keyword(KwTy::Pure) => Ok(EffectMode::Pure),
            _ => errf!("{}", err_msg),
        }
    }

    fn parse_call_target_head(&mut self, head: Token, err_msg: &'static str) -> Ret<CallTarget> {
        match head {
            Token::Keyword(KwTy::This) => Ok(CallTarget::This),
            Token::Keyword(KwTy::Self_) => Ok(CallTarget::Self_),
            Token::Keyword(KwTy::Upper) => Ok(CallTarget::Upper),
            Token::Keyword(KwTy::Super) => Ok(CallTarget::Super),
            Token::Keyword(KwTy::Ext) => Ok(CallTarget::Ext(self.parse_lib_ctor_index(err_msg)?)),
            Token::Keyword(KwTy::Use) => Ok(CallTarget::Use(self.parse_lib_ctor_index(err_msg)?)),
            Token::Identifier(id) | Token::RawIdentifier(id) => {
                Ok(CallTarget::Ext(self.link_lib(&id)?))
            }
            Token::Integer(..) => Ok(CallTarget::Ext(Self::parse_lib_index_token(&head)?)),
            _ => errf!("{}", err_msg),
        }
    }

    fn parse_generic_call_target_selector(
        &mut self,
        head: Token,
        err_msg: &'static str,
    ) -> Ret<(CallTarget, [u8; 4])> {
        let target = self.parse_call_target_head(head, err_msg)?;
        self.cursor.expect_keyword(KwTy::Dot, err_msg)?;
        let selector = self.cursor.next()?;
        let check = self.check_target_of(target);
        Ok((target, self.parse_call_selector_token(&selector, check)?))
    }

    fn parse_codecall_target_selector(
        &mut self,
        head: Token,
        err_msg: &'static str,
    ) -> Ret<(u8, [u8; 4])> {
        let idx = match head {
            Token::Identifier(id) | Token::RawIdentifier(id) => self.link_lib(&id)?,
            Token::Integer(..) => Self::parse_lib_index_token(&head)?,
            Token::Keyword(KwTy::Ext) => self.parse_lib_ctor_index(err_msg)?,
            _ => return errf!("{}", err_msg),
        };
        self.cursor.expect_keyword(KwTy::Dot, err_msg)?;
        let check = self.lib_check_target(idx);
        let selector = self.cursor.next()?;
        Ok((idx, self.parse_call_selector_token(&selector, check)?))
    }

    fn parse_shortcut_lib_selector(
        &mut self,
        head: Token,
        err_msg: &'static str,
    ) -> Ret<(u8, [u8; 4])> {
        let idx = match head {
            Token::Identifier(id) | Token::RawIdentifier(id) => self.link_lib(&id)?,
            Token::Integer(..) => Self::parse_lib_index_token(&head)?,
            Token::Keyword(KwTy::Ext) => self.parse_lib_ctor_index(err_msg)?,
            _ => return errf!("{}", err_msg),
        };
        self.cursor.expect_keyword(KwTy::DColon, err_msg)?;
        let check = self.lib_check_target(idx);
        let selector = self.cursor.next()?;
        Ok((idx, self.parse_call_selector_token(&selector, check)?))
    }

    /// T3 check target of a library index (codecall / shortcut lib forms).
    fn lib_check_target(&self, idx: u8) -> CheckTarget {
        match self.lib_name_of_idx(idx) {
            Some(name) => CheckTarget::Lib(name.to_string()),
            None => CheckTarget::Skip,
        }
    }

    fn parse_short_lib_call_spec<F>(
        &mut self,
        inst: Bytecode,
        body_label: &'static str,
        err_msg: &'static str,
        build: F,
    ) -> Ret<CallSpec>
    where
        F: FnOnce(u8, FnSign) -> CallSpec,
    {
        let first = self.cursor.next()?;
        if let Ok(body) = Self::parse_fixed_body_token::<5>(&first, body_label) {
            return decode_user_call_site(inst, &body)
                .map_err(|e| sys::Error::normal(e.to_string()));
        }
        let (idx, selector) = self.parse_shortcut_lib_selector(first, err_msg)?;
        Ok(build(idx, selector))
    }

    pub(super) fn parse_short_lib_call_invoke<F>(
        &mut self,
        inst: Bytecode,
        body_label: &'static str,
        err_msg: &'static str,
        build: F,
    ) -> Ret<Box<dyn IRNode>>
    where
        F: FnOnce(u8, FnSign) -> CallSpec,
    {
        let call = self.parse_short_lib_call_spec(inst, body_label, err_msg, build)?;
        self.build_call_node(call, false)
    }

    fn parse_short_local_call_spec<F>(
        &mut self,
        inst: Bytecode,
        body_label: &'static str,
        err_msg: &'static str,
        build: F,
    ) -> Ret<CallSpec>
    where
        F: FnOnce(FnSign) -> CallSpec,
    {
        let first = self.cursor.next()?;
        if let Ok(body) = Self::parse_fixed_body_token::<4>(&first, body_label) {
            return decode_user_call_site(inst, &body)
                .map_err(|e| sys::Error::normal(e.to_string()));
        }
        let idx = Self::parse_lib_index_token(&first).map_err(|_| err_msg.to_string())?;
        if idx != 0 {
            return errf!("{} must use 0::selector", body_label);
        }
        self.cursor.expect_keyword(KwTy::DColon, err_msg)?;
        let selector = self.cursor.next()?;
        // Short local forms (`callself 0::sel`, decompiled bodies) carry no
        // receiver spelling; the T3 checks run on the dot-form call sites.
        Ok(build(
            self.parse_call_selector_token(&selector, CheckTarget::Skip)?,
        ))
    }

    pub(super) fn parse_short_local_call_invoke<F>(
        &mut self,
        inst: Bytecode,
        body_label: &'static str,
        err_msg: &'static str,
        build: F,
    ) -> Ret<Box<dyn IRNode>>
    where
        F: FnOnce(FnSign) -> CallSpec,
    {
        let call = self.parse_short_local_call_spec(inst, body_label, err_msg, build)?;
        self.build_call_node(call, false)
    }
}

fn parse_fin_func_spec(id: &str) -> Ret<Option<(Bytecode, u8, usize, bool)>> {
    let Some(spec) = fin_source_call_spec(id).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    Ok(Some((
        spec.family,
        spec.id,
        spec.argc().map_err(|e| e.to_string())? as usize,
        true,
    )))
}

fn build_fin_ir_func(
    inst: Bytecode,
    fin_id: u8,
    argvs: Vec<Box<dyn IRNode>>,
    hrtv: bool,
) -> Ret<Box<dyn IRNode>> {
    build_param1_multi_node(hrtv, inst, fin_id, argvs)
        .map_err(|e| sys::Error::normal(e.to_string()))
}

pub(super) fn build_log_irnode(
    inst: Bytecode,
    argvs: Vec<Box<dyn IRNode>>,
) -> Ret<Box<dyn IRNode>> {
    let mut argvs = std::collections::VecDeque::from(argvs);
    let take = |argvs: &mut std::collections::VecDeque<Box<dyn IRNode>>| argvs.pop_front().unwrap();
    Ok(match inst {
        Bytecode::LOG1 => Box::new(IRNodeDouble {
            hrtv: false,
            inst,
            subx: take(&mut argvs),
            suby: take(&mut argvs),
        }),
        Bytecode::LOG2 => Box::new(IRNodeTriple {
            hrtv: false,
            inst,
            subx: take(&mut argvs),
            suby: take(&mut argvs),
            subz: take(&mut argvs),
        }),
        Bytecode::LOG3 => Box::new(IRNodeQuad {
            hrtv: false,
            inst,
            subx: take(&mut argvs),
            suby: take(&mut argvs),
            subz: take(&mut argvs),
            subw: take(&mut argvs),
        }),
        Bytecode::LOG4 => Box::new(IRNodeQuint {
            hrtv: false,
            inst,
            suba: take(&mut argvs),
            subb: take(&mut argvs),
            subc: take(&mut argvs),
            subd: take(&mut argvs),
            sube: take(&mut argvs),
        }),
        _ => return errf!("log opcode invalid"),
    })
}

fn build_ir_func(
    inst: Bytecode,
    pms: usize,
    args: usize,
    rs: usize,
    argvs: Vec<Box<dyn IRNode>>,
) -> Ret<Box<dyn IRNode>> {
    fn take_immediate_u8(arg: &dyn IRNode) -> Ret<u8> {
        use Bytecode::*;
        if let Some(node) = arg.as_any().downcast_ref::<IRNodeWrapOne>() {
            return take_immediate_u8(&*node.node);
        }
        // C8: a named-constant reference emits exactly its push chain — the
        // same immediate bytes the inlined literal produced pre-C8 — so the
        // immediate-operand check sees through the marker (the width law
        // still applies: only P0..P3 / PU8 faces fit).
        // C9 wire-A: an immediate-operand consumption bakes the constant's
        // bytes into ANOTHER instruction — no relocation region exists for
        // it (plan C9 task 5 reserves the immediate-bit slot kind), so the
        // reference retires from the region reconciliation tally.
        if let Some(node) = arg.as_any().downcast_ref::<IRNodeConstRef>() {
            crate::ir::c9_retire_const_ref_immediate(&node.name);
            return take_immediate_u8(&*node.node);
        }
        if let Some(node) = arg.as_any().downcast_ref::<IRNodeLeaf>() {
            return match node.inst {
                P0 => Ok(0),
                P1 => Ok(1),
                P2 => Ok(2),
                P3 => Ok(3),
                _ => errf!("ir func call param must be an immediate u8 literal"),
            };
        }
        if let Some(node) = arg.as_any().downcast_ref::<IRNodeParam1>()
            && node.inst == PU8
        {
            return Ok(node.para);
        }
        errf!("ir func call param must be an immediate u8 literal")
    }

    let mut argvs = std::collections::VecDeque::from(argvs);
    let hrtv = rs == 1;
    let take = |argvs: &mut std::collections::VecDeque<Box<dyn IRNode>>| argvs.pop_front().unwrap();
    let take_param = |argvs: &mut std::collections::VecDeque<Box<dyn IRNode>>| -> Ret<u8> {
        let arg = take(argvs);
        take_immediate_u8(arg.as_ref())
    };
    if pms == 0 {
        return Ok(match args {
            0 => Box::new(IRNodeLeaf::notext(hrtv, inst)),
            1 => Box::new(IRNodeSingle {
                hrtv,
                inst,
                subx: take(&mut argvs),
            }),
            2 => Box::new(IRNodeDouble {
                hrtv,
                inst,
                subx: take(&mut argvs),
                suby: take(&mut argvs),
            }),
            3 => Box::new(IRNodeTriple {
                hrtv,
                inst,
                subx: take(&mut argvs),
                suby: take(&mut argvs),
                subz: take(&mut argvs),
            }),
            4 => Box::new(IRNodeQuad {
                hrtv,
                inst,
                subx: take(&mut argvs),
                suby: take(&mut argvs),
                subz: take(&mut argvs),
                subw: take(&mut argvs),
            }),
            5 => Box::new(IRNodeQuint {
                hrtv,
                inst,
                suba: take(&mut argvs),
                subb: take(&mut argvs),
                subc: take(&mut argvs),
                subd: take(&mut argvs),
                sube: take(&mut argvs),
            }),
            _ => return errf!("cannot match ir call type: params({}), args({})", pms, args),
        });
    }
    if pms == 1 {
        let para = take_param(&mut argvs)?;
        return Ok(match args {
            0 => Box::new(IRNodeParam1 {
                hrtv,
                inst,
                para,
                text: s!(""),
            }),
            1 => push_single_p1_hr(hrtv, inst, para, take(&mut argvs)),
            _ => return errf!("cannot match ir call type: params({}), args({})", pms, args),
        });
    }
    if pms == 2 {
        let p1 = take_param(&mut argvs)?;
        let p2 = take_param(&mut argvs)?;
        return Ok(match args {
            0 => Box::new(IRNodeParam2 {
                hrtv,
                inst,
                para: [p1, p2],
            }),
            1 => Box::new(IRNodeParam2Single {
                hrtv,
                inst,
                para: [p1, p2],
                subx: take(&mut argvs),
            }),
            _ => return errf!("cannot match ir call type: params({}), args({})", pms, args),
        });
    }
    errf!("cannot match ir call type: params({}), args({})", pms, args)
}

fn concat_func_args(mut args: Vec<Box<dyn IRNode>>) -> Ret<Box<dyn IRNode>> {
    let Some(mut res) = args.pop() else {
        return Ok(push_inst(Bytecode::PNBUF));
    };
    while let Some(arg) = args.pop() {
        res = Box::new(IRNodeDouble {
            hrtv: true,
            inst: Bytecode::CAT,
            subx: arg,
            suby: res,
        });
    }
    Ok(res)
}

fn pack_call_args(mut subs: Vec<Box<dyn IRNode>>) -> Ret<Box<dyn IRNode>> {
    match crate::value::classify_call_args_len(subs.len()).map_err(|e| e.to_string())? {
        crate::value::CallArgsPack::Nil => Ok(push_nil()),
        crate::value::CallArgsPack::Raw => Ok(subs.pop().unwrap()),
        crate::value::CallArgsPack::Tuple => {
            let len = subs.len();
            subs.push(push_num(len as u128));
            subs.push(push_inst(Bytecode::PACKTUPLE));
            Ok(Box::new(Syntax::build_irlist(subs)?))
        }
    }
}

pub(super) fn pack_explicit_tuple(mut subs: Vec<Box<dyn IRNode>>) -> Ret<Box<dyn IRNode>> {
    let len = subs.len();
    if len == 0 {
        return errf!("tuple {{ }} cannot be empty");
    }
    subs.push(push_num(len as u128));
    subs.push(push_inst(Bytecode::PACKTUPLE));
    Ok(Box::new(Syntax::build_irlist(subs)?))
}

/// §3.1 same-cluster scalar conversion domain (matches VM `cast_param`):
/// - identical scalar types
/// - `uint ↔ uint` (bidirectional; runtime range check on narrowing)
/// - `Address ↔ Bytes` (21-byte lossless / length+version check)
/// - `Bool` / `Nil` / `Compo` only match themselves (no `Bool ↔ uint`, etc.)
pub(super) fn same_cluster_scalar(src: ValueTy, dst: ValueTy) -> bool {
    if src == dst {
        return true;
    }
    if src.is_uint() && dst.is_uint() {
        return true;
    }
    matches!(
        (src, dst),
        (ValueTy::Address, ValueTy::Bytes) | (ValueTy::Bytes, ValueTy::Address)
    )
}

fn pick_action_func(id: &str) -> Option<(bool, Bytecode, u8, usize, ValueTy)> {
    if let Some(x) = ACTION_ENV_DEFS.iter().find(|f| f.1 == id) {
        return Some((true, Bytecode::ACTENV, x.0, x.3, x.2));
    }
    if let Some(x) = ACTION_VIEW_DEFS.iter().find(|f| f.1 == id) {
        return Some((true, Bytecode::ACTVIEW, x.0, x.3, x.2));
    }
    if let Some(x) = ACTION_DEFS.iter().find(|f| f.1 == id) {
        return Some((false, Bytecode::ACTION, x.0, x.3, x.2));
    }
    None
}

/// R8/C2: table-driven L1 return type for the `IrFn` builtin family, verified
/// against `vm/src/interpreter/execute.rs` and the `Bytecode` metadata table.
///
/// CHANGES C2 scheme 1 (2026-12-04): this match is **exhaustive over `IrFn`
/// with no wildcard arm** — adding an `irfn_define!` variant fails this build
/// until it is classified here. Three documented buckets:
/// 1. precise static models (executor-verifiable return types);
/// 2. `Dynamic` — genuinely runtime-typed primitives (storage/global/memory/
///    status/heap reads): permanent residents (C2 negative list, `storage_load` etc.);
/// 3. `Opaque` — table-unmodeled shapes (receiver/operand-dependent or
///    stack-value results an inst-only table cannot pin). Opaque carries the
///    Dynamic treatment (CHANGES C2 scheme 2).
pub(crate) fn ir_fn_return_l1(func: IrFn) -> crate::ir::L1Ty {
    use crate::ir::L1Ty;
    match func {
        // -- precise static models ----------------------------------------
        IrFn::size => L1Ty::Scalar(ValueTy::U16),
        IrFn::length => L1Ty::Scalar(ValueTy::U32),
        IrFn::byte | IrFn::type_id => L1Ty::Scalar(ValueTy::U8),
        IrFn::type_is | IrFn::has_key => L1Ty::Scalar(ValueTy::Bool),
        IrFn::buf_cut
        | IrFn::buf_set
        | IrFn::buf_left
        | IrFn::buf_right
        | IrFn::buf_left_drop
        | IrFn::buf_right_drop
        | IrFn::heap_read
        // ITEMCAT: list -> bytes (execute.rs:808 "ITEMCAT: list -> bytes").
        | IrFn::item_concat
        // MPATCH returns sha2(final) (execute.rs:1127, same digest as SPATCH).
        | IrFn::memory_patch
        // SPATCH returns the sha2 digest (execute.rs:997 `host.spatch` ->
        // `digest`); the pre-C2 table modeled it `Nil` against the executor.
        | IrFn::storage_patch => L1Ty::Scalar(ValueTy::Bytes),
        IrFn::new_list
        | IrFn::new_map
        | IrFn::tuple_to_list
        | IrFn::keys
        | IrFn::values
        | IrFn::clone
        | IrFn::insert
        | IrFn::remove
        | IrFn::clear
        | IrFn::merge
        | IrFn::append
        | IrFn::item_set => L1Ty::Scalar(ValueTy::Compo),
        // Output-0 family (metadata `output = 0`): the convention models
        // "returns nothing" as `Nil` (R8 baseline), plus the C2 additions
        // unpack/local_alloc/local_x_put/memory_once (same metadata shape).
        IrFn::storage_new
        | IrFn::storage_del
        | IrFn::storage_edit
        | IrFn::storage_rent
        | IrFn::storage_recv
        | IrFn::global_put
        | IrFn::memory_put
        | IrFn::status_put
        | IrFn::heap_write
        | IrFn::heap_write_x
        | IrFn::heap_write_xl
        | IrFn::heap_grow
        | IrFn::unpack
        | IrFn::local_alloc
        | IrFn::local_x_put
        | IrFn::memory_once => L1Ty::Scalar(ValueTy::Nil),
        // -- genuinely runtime-typed: permanent Dynamic residents ----------
        // Declared types do not reach storage/memory/status/heap; the value's
        // type is a runtime fact (C2 negative list: `storage_load` stays
        // `Dynamic`).
        IrFn::storage_load
        | IrFn::storage_stat
        | IrFn::global_get
        | IrFn::memory_get
        | IrFn::memory_take
        | IrFn::status_get
        | IrFn::heap_read_uint
        | IrFn::heap_read_uint_long => L1Ty::Dynamic,
        // -- table-unmodeled shapes: Opaque (Dynamic treatment) ------------
        // Receiver/operand-dependent results (the precise rule lives at the
        // l1_of shape level: `choose`/`item_get`/`cast_to`, arithmetic width
        // families) and stack-value ops (`roll`/`roll_0`/`local_x`).
        IrFn::cast_to
        | IrFn::roll_0
        | IrFn::roll
        | IrFn::choose
        | IrFn::item_get
        | IrFn::take_first
        | IrFn::take_last
        | IrFn::local_x
        | IrFn::increase
        | IrFn::decrease
        | IrFn::div_up
        | IrFn::div_exact_op
        | IrFn::add_mod
        | IrFn::mul_mod
        | IrFn::mul_div
        | IrFn::mul_div_up
        | IrFn::mul_add
        | IrFn::mul_sub
        | IrFn::clamp
        | IrFn::abs_diff
        | IrFn::max
        | IrFn::min => L1Ty::Opaque,
    }
}

/// R8: map a catalog `ValueTy` (`NativeFunc`/`NativeEnv`/`NativeCtl`/`ACTION*`)
/// into an L1 return type. When `nil_is_dynamic` is true (`NativeCtl`),
/// `ValueTy::Nil` means dynamic/unspecified per `native_catalog.rs`.
pub(crate) fn value_ty_to_builtin_l1(ty: ValueTy, nil_is_dynamic: bool) -> crate::ir::L1Ty {
    match ty {
        ValueTy::Nil if nil_is_dynamic => crate::ir::L1Ty::Dynamic,
        ValueTy::Tuple | ValueTy::Handle => crate::ir::L1Ty::Dynamic,
        other => crate::ir::L1Ty::Scalar(other),
    }
}

/// R8/C2: derive the L1 return type of a builtin IR node (`IrFn`, `NativeFunc`,
/// `NativeEnv`, `NativeCtl`, `ACTION`, `ACTENV`, `ACTVIEW`) directly from its
/// opcode + immediate without altering the IR tree (zero bytecode / decompile
/// drift).
///
/// CHANGES C2 / D6: the built-in layer (Native*/ACTION catalogs) stays
/// wildcard — no exhaustive-match obligation here. The `IrFn` family consults
/// `ir_fn_return_l1` through `IrFn::from_bytecode` and passes its verdict
/// straight through: precise models as `Some(known)`, permanent `Dynamic`
/// residents as `Some(Dynamic)`, unmodeled shapes as `Some(Opaque)` (Dynamic
/// treatment). `None` only means "this node shape carries no builtin".
pub(super) fn builtin_node_l1(node: &dyn IRNode) -> Option<crate::ir::L1Ty> {
    if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1>() {
        return builtin_param1_l1(p);
    }
    if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1Single>() {
        return builtin_param1_single_l1(p);
    }
    if let Some(s) = node.as_any().downcast_ref::<IRNodeSingle>() {
        return IrFn::from_bytecode(s.inst).map(ir_fn_return_l1);
    }
    if let Some(d) = node.as_any().downcast_ref::<IRNodeDouble>() {
        return IrFn::from_bytecode(d.inst).map(ir_fn_return_l1);
    }
    if let Some(t) = node.as_any().downcast_ref::<IRNodeTriple>() {
        return IrFn::from_bytecode(t.inst).map(ir_fn_return_l1);
    }
    if let Some(l) = node.as_any().downcast_ref::<IRNodeLeaf>() {
        return IrFn::from_bytecode(l.inst).map(ir_fn_return_l1);
    }
    None
}

/// Catalog lookups for the `IRNodeParam1` carrier shape (`NTENV`/`ACTENV`/
/// `ACTVIEW`/`ACTION`). CHANGES C2 / D6: the built-in layer stays wildcard
/// (`_ => None`), no exhaustive-match obligation.
pub(super) fn builtin_param1_l1(p: &IRNodeParam1) -> Option<crate::ir::L1Ty> {
    match p.inst {
        Bytecode::NTENV => NativeEnv::try_from_u8(p.para)
            .ok()
            .map(|e| value_ty_to_builtin_l1(e.rty_of(), false)),
        Bytecode::ACTENV => {
            search_act_by_id(p.para, &ACTION_ENV_DEFS).map(|d| value_ty_to_builtin_l1(d.2, false))
        }
        Bytecode::ACTVIEW => {
            search_act_by_id(p.para, &ACTION_VIEW_DEFS).map(|d| value_ty_to_builtin_l1(d.2, false))
        }
        Bytecode::ACTION => {
            search_act_by_id(p.para, &ACTION_DEFS).map(|d| value_ty_to_builtin_l1(d.2, false))
        }
        _ => None,
    }
}

/// Catalog lookups for the `IRNodeParam1Single` carrier shape (`NTFUNC`/
/// `NTCTL`/`ACTVIEW`/`ACTION`); other opcodes consult the `IrFn` L1 table
/// (`increase`/`decrease` are the source-reachable carriers here). D6:
/// catalog arms stay wildcard.
pub(super) fn builtin_param1_single_l1(p: &IRNodeParam1Single) -> Option<crate::ir::L1Ty> {
    match p.inst {
        Bytecode::NTFUNC => NativeFunc::try_from_u8(p.para)
            .ok()
            .map(|f| value_ty_to_builtin_l1(f.rty_of(), false)),
        Bytecode::NTCTL => NativeCtl::try_from_u8(p.para)
            .ok()
            .map(|c| value_ty_to_builtin_l1(c.rty_of(), true)),
        Bytecode::ACTVIEW => {
            search_act_by_id(p.para, &ACTION_VIEW_DEFS).map(|d| value_ty_to_builtin_l1(d.2, false))
        }
        Bytecode::ACTION => {
            search_act_by_id(p.para, &ACTION_DEFS).map(|d| value_ty_to_builtin_l1(d.2, false))
        }
        _ => IrFn::from_bytecode(p.inst).map(ir_fn_return_l1),
    }
}

/// C2 (CHANGES C2 scheme 1): exhaustive `Bytecode` classification for the
/// opcode/shape combinations `l1_of` does not model with a dedicated rule.
/// Every one of the 256 `Bytecode` variants is named — adding a variant
/// fails this match until it is classified (the compile-time obligation).
///
/// - The 74 `IrFn`-family opcodes consult the wildcard-free
///   `ir_fn_return_l1` table (precise model / permanent `Dynamic` resident /
///   `Opaque` unmodeled).
/// - Everything else (push/stack/control/call/log protocol opcodes, the
///   reserved hole opcodes, and non-`IrFn` builtins) is `L1Ty::Opaque`:
///   a table-unmodeled expression shape with the `Dynamic` treatment
///   (CHANGES C2 scheme 2).
pub(crate) fn unmodeled_opcode_l1(inst: Bytecode) -> crate::ir::L1Ty {
    match inst {
        // IrFn builtin space: the L1 table classifies each variant.
        Bytecode::ABSDIFF
        | Bytecode::ADDMOD
        | Bytecode::ALLOC
        | Bytecode::APPEND
        | Bytecode::BUFSET
        | Bytecode::BYTE
        | Bytecode::CHOOSE
        | Bytecode::CLAMP
        | Bytecode::CLEAR
        | Bytecode::CLONE
        | Bytecode::CTO
        | Bytecode::CUT
        | Bytecode::DEC
        | Bytecode::DIVEXACT
        | Bytecode::DIVUP
        | Bytecode::GETX
        | Bytecode::GGET
        | Bytecode::GPUT
        | Bytecode::HASKEY
        | Bytecode::HGROW
        | Bytecode::HREAD
        | Bytecode::HREADU
        | Bytecode::HREADUL
        | Bytecode::HWRITE
        | Bytecode::HWRITEX
        | Bytecode::HWRITEXL
        | Bytecode::INC
        | Bytecode::INSERT
        | Bytecode::ITEMCAT
        | Bytecode::ITEMGET
        | Bytecode::ITEMSET
        | Bytecode::KEYS
        | Bytecode::LDROP
        | Bytecode::LEFT
        | Bytecode::LENGTH
        | Bytecode::MAX
        | Bytecode::MERGE
        | Bytecode::MGET
        | Bytecode::MIN
        | Bytecode::MONCE
        | Bytecode::MPATCH
        | Bytecode::MPUT
        | Bytecode::MTAKE
        | Bytecode::MULADD
        | Bytecode::MULDIV
        | Bytecode::MULDIVUP
        | Bytecode::MULMOD
        | Bytecode::MULSUB
        | Bytecode::NEWLIST
        | Bytecode::NEWMAP
        | Bytecode::PUTX
        | Bytecode::RDROP
        | Bytecode::REMOVE
        | Bytecode::RIGHT
        | Bytecode::ROLL
        | Bytecode::ROLL0
        | Bytecode::SDEL
        | Bytecode::SEDIT
        | Bytecode::SGET
        | Bytecode::SIZE
        | Bytecode::SLOAD
        | Bytecode::SNEW
        | Bytecode::SPATCH
        | Bytecode::SPUT
        | Bytecode::SRECV
        | Bytecode::SRENT
        | Bytecode::SSTAT
        | Bytecode::TAKEFIRST
        | Bytecode::TAKELAST
        | Bytecode::TID
        | Bytecode::TIS
        | Bytecode::TUPLE2LIST
        | Bytecode::UNPACK
        | Bytecode::VALUES => {
            ir_fn_return_l1(IrFn::from_bytecode(inst).expect("IrFn opcode classified above"))
        }
        // Protocol space (never an L1-modeled expression producer) and the
        // reserved hole opcodes: unmodeled shape -> Opaque.
        Bytecode::ACTION
        | Bytecode::____________01
        | Bytecode::____________02
        | Bytecode::____________03
        | Bytecode::____________04
        | Bytecode::____________05
        | Bytecode::ACTVIEW
        | Bytecode::ACTENV
        | Bytecode::NTENV
        | Bytecode::NTCTL
        | Bytecode::NTFUNC
        | Bytecode::____________0b
        | Bytecode::____________0c
        | Bytecode::____________0d
        | Bytecode::____________0e
        | Bytecode::____________0f
        | Bytecode::____________10
        | Bytecode::____________11
        | Bytecode::CODE_CALL
        | Bytecode::CALL
        | Bytecode::CALLEXT
        | Bytecode::CALLEXTVIEW
        | Bytecode::CALLUSEVIEW
        | Bytecode::CALLUSEPURE
        | Bytecode::CALLTHIS
        | Bytecode::CALLSELF
        | Bytecode::CALLSUPER
        | Bytecode::CALLSELFVIEW
        | Bytecode::CALLSELFPURE
        | Bytecode::____________1d
        | Bytecode::____________1e
        | Bytecode::____________1f
        | Bytecode::PU8
        | Bytecode::PU16
        | Bytecode::PBUF
        | Bytecode::PBUFL
        | Bytecode::P0
        | Bytecode::P1
        | Bytecode::P2
        | Bytecode::P3
        | Bytecode::PNIL
        | Bytecode::PNBUF
        | Bytecode::PTRUE
        | Bytecode::PFALSE
        | Bytecode::____________2c
        | Bytecode::____________2d
        | Bytecode::____________2e
        | Bytecode::____________2f
        | Bytecode::CU8
        | Bytecode::CU16
        | Bytecode::CU32
        | Bytecode::CU64
        | Bytecode::CU128
        | Bytecode::____________35
        | Bytecode::CBYTES
        | Bytecode::TNIL
        | Bytecode::TLIST
        | Bytecode::TMAP
        | Bytecode::____________3d
        | Bytecode::____________3e
        | Bytecode::____________3f
        | Bytecode::DUP
        | Bytecode::DUPN
        | Bytecode::POP
        | Bytecode::POPN
        | Bytecode::SWAP
        | Bytecode::REV
        | Bytecode::CAT
        | Bytecode::JOIN
        | Bytecode::____________53
        | Bytecode::____________54
        | Bytecode::____________55
        | Bytecode::____________56
        | Bytecode::____________57
        | Bytecode::PACKLIST
        | Bytecode::PACKMAP
        | Bytecode::PACKTUPLE
        | Bytecode::____________6e
        | Bytecode::____________6f
        | Bytecode::____________77
        | Bytecode::____________78
        | Bytecode::XLG
        | Bytecode::XOP
        | Bytecode::GET
        | Bytecode::PUT
        | Bytecode::GET0
        | Bytecode::GET1
        | Bytecode::GET2
        | Bytecode::GET3
        | Bytecode::____________84
        | Bytecode::____________85
        | Bytecode::____________86
        | Bytecode::____________87
        | Bytecode::____________88
        | Bytecode::LOG1
        | Bytecode::LOG2
        | Bytecode::LOG3
        | Bytecode::LOG4
        | Bytecode::____________94
        | Bytecode::____________95
        | Bytecode::AND
        | Bytecode::OR
        | Bytecode::EQ
        | Bytecode::NEQ
        | Bytecode::LT
        | Bytecode::GT
        | Bytecode::LE
        | Bytecode::GE
        | Bytecode::NOT
        | Bytecode::____________a9
        | Bytecode::____________aa
        | Bytecode::BSHR
        | Bytecode::BSHL
        | Bytecode::BXOR
        | Bytecode::BOR
        | Bytecode::BAND
        | Bytecode::ADD
        | Bytecode::SUB
        | Bytecode::MUL
        | Bytecode::DIV
        | Bytecode::MOD
        | Bytecode::POW
        | Bytecode::SQRT
        | Bytecode::SQRTUP
        | Bytecode::____________be
        | Bytecode::____________bf
        | Bytecode::____________c8
        | Bytecode::____________c9
        | Bytecode::FINPOW3
        | Bytecode::FINP4
        | Bytecode::FINP3
        | Bytecode::FIN4
        | Bytecode::FIN3
        | Bytecode::FIN2
        | Bytecode::____________d0
        | Bytecode::____________d1
        | Bytecode::____________d2
        | Bytecode::____________d3
        | Bytecode::____________d4
        | Bytecode::____________d5
        | Bytecode::____________d6
        | Bytecode::____________d7
        | Bytecode::____________d8
        | Bytecode::____________d9
        | Bytecode::____________da
        | Bytecode::____________db
        | Bytecode::____________dc
        | Bytecode::____________dd
        | Bytecode::____________de
        | Bytecode::____________df
        | Bytecode::JMPL
        | Bytecode::JMPS
        | Bytecode::JMPSL
        | Bytecode::BRL
        | Bytecode::BRS
        | Bytecode::BRSL
        | Bytecode::BRSLN
        | Bytecode::____________e7
        | Bytecode::____________e8
        | Bytecode::____________e9
        | Bytecode::REQ
        | Bytecode::AST
        | Bytecode::ERR
        | Bytecode::ABT
        | Bytecode::RET
        | Bytecode::END
        | Bytecode::IRBYTECODE
        | Bytecode::IRLIST
        | Bytecode::IRBLOCK
        | Bytecode::IRBLOCKR
        | Bytecode::IRIF
        | Bytecode::IRIFR
        | Bytecode::IRWHILE
        | Bytecode::IRBREAK
        | Bytecode::IRCONTINUE
        | Bytecode::____________f9
        | Bytecode::____________fa
        | Bytecode::____________fb
        | Bytecode::____________fc
        | Bytecode::BURN
        | Bytecode::NOP
        | Bytecode::NT => crate::ir::L1Ty::Opaque,
    }
}

#[cfg(test)]
mod r8_builtin_return_table_tests {
    use super::*;
    use crate::ir::L1Ty;

    #[test]
    fn ir_fn_table_matches_vm_opcodes() {
        // C2: the table is exhaustive over IrFn; these asserts pin the bucket
        // boundaries (precise / Dynamic residents / Opaque).
        let l1_of_fn = |name: &str| -> (IrFn, crate::ir::L1Ty) {
            let (f, _, _, _, _) = IrFn::from_name(name).expect("IrFn variant");
            (f, ir_fn_return_l1(f))
        };
        assert_eq!(l1_of_fn("size"), (IrFn::size, L1Ty::Scalar(ValueTy::U16)));
        assert_eq!(
            l1_of_fn("length"),
            (IrFn::length, L1Ty::Scalar(ValueTy::U32))
        );
        assert_eq!(l1_of_fn("byte").1, L1Ty::Scalar(ValueTy::U8));
        assert_eq!(l1_of_fn("type_id").1, L1Ty::Scalar(ValueTy::U8));
        assert_eq!(l1_of_fn("type_is").1, L1Ty::Scalar(ValueTy::Bool));
        assert_eq!(l1_of_fn("has_key").1, L1Ty::Scalar(ValueTy::Bool));
        for name in [
            "buf_cut",
            "buf_set",
            "buf_left",
            "buf_right",
            "buf_left_drop",
            "buf_right_drop",
            "heap_read",
            // C2 precise-model additions (executor-verified):
            "item_concat",   // ITEMCAT: list -> bytes
            "memory_patch",  // MPATCH: sha2(final)
            "storage_patch", // SPATCH: sha2 digest (was mis-tabled Nil pre-C2)
        ] {
            let (f, l1) = l1_of_fn(name);
            assert_eq!(l1, L1Ty::Scalar(ValueTy::Bytes), "IrFn::{f:?}");
        }
        for name in [
            "new_list",
            "new_map",
            "tuple_to_list",
            "keys",
            "values",
            "clone",
            "insert",
            "remove",
            "clear",
            "merge",
            "append",
            "item_set",
        ] {
            let (f, l1) = l1_of_fn(name);
            assert_eq!(l1, L1Ty::Scalar(ValueTy::Compo), "IrFn::{f:?}");
        }
        for name in [
            "storage_new",
            "storage_del",
            "storage_edit",
            "storage_rent",
            "storage_recv",
            "global_put",
            "memory_put",
            "status_put",
            "heap_write",
            "heap_write_x",
            "heap_write_xl",
            "heap_grow",
            "unpack",
            "local_alloc",
            "local_x_put",
            "memory_once",
        ] {
            let (f, l1) = l1_of_fn(name);
            assert_eq!(l1, L1Ty::Scalar(ValueTy::Nil), "IrFn::{f:?}");
        }
        // Permanent Dynamic residents (C2 negative list: storage_load etc.).
        for name in [
            "storage_load",
            "storage_stat",
            "global_get",
            "memory_get",
            "memory_take",
            "status_get",
            "heap_read_uint",
            "heap_read_uint_long",
        ] {
            let (f, l1) = l1_of_fn(name);
            assert!(matches!(l1, L1Ty::Dynamic), "IrFn::{f:?} must stay Dynamic");
        }
        // Table-unmodeled shapes: Opaque (Dynamic treatment).
        for name in [
            "cast_to",
            "roll_0",
            "roll",
            "choose",
            "item_get",
            "take_first",
            "take_last",
            "local_x",
            "increase",
            "decrease",
            "div_up",
            "div_exact_op",
            "add_mod",
            "mul_mod",
            "mul_div",
            "mul_div_up",
            "mul_add",
            "mul_sub",
            "clamp",
            "abs_diff",
            "max",
            "min",
        ] {
            let (f, l1) = l1_of_fn(name);
            assert!(matches!(l1, L1Ty::Opaque), "IrFn::{f:?} must be Opaque");
        }
    }

    /// C2: every IrFn variant maps to a distinct bytecode and back; the
    /// OPCODE_TABLE covers the whole enum (macro-generated over the same
    /// `irfn_define!` list).
    #[test]
    fn ir_fn_opcode_table_roundtrips() {
        let mut seen = std::collections::HashSet::new();
        for (f, b) in IrFn::OPCODE_TABLE {
            assert!(seen.insert(*b as u8), "duplicate opcode {b:?}");
            assert_eq!(IrFn::from_bytecode(*b), Some(*f));
        }
        assert_eq!(seen.len(), IrFn::OPCODE_TABLE.len());
        // Non-IrFn protocol opcodes answer None (not a modeling debt).
        assert_eq!(IrFn::from_bytecode(Bytecode::ADD), None);
        assert_eq!(IrFn::from_bytecode(Bytecode::RET), None);
        assert_eq!(IrFn::from_bytecode(Bytecode::PACKLIST), None);
    }

    #[test]
    fn native_and_action_catalog_return_types() {
        assert_eq!(
            value_ty_to_builtin_l1(NativeFunc::sha2.rty_of(), false),
            L1Ty::Scalar(ValueTy::Bytes)
        );
        assert_eq!(
            value_ty_to_builtin_l1(NativeFunc::verify_signature.rty_of(), false),
            L1Ty::Scalar(ValueTy::Bool)
        );
        assert_eq!(
            value_ty_to_builtin_l1(NativeFunc::hac_to_mei.rty_of(), false),
            L1Ty::Scalar(ValueTy::U64)
        );
        assert_eq!(
            value_ty_to_builtin_l1(NativeFunc::hac_to_zhu.rty_of(), false),
            L1Ty::Scalar(ValueTy::U128)
        );
        assert_eq!(
            value_ty_to_builtin_l1(NativeFunc::buf_address.rty_of(), false),
            L1Ty::Scalar(ValueTy::Address)
        );
        assert!(matches!(
            value_ty_to_builtin_l1(NativeFunc::asset_meta_fields.rty_of(), false),
            L1Ty::Dynamic
        ));
        assert_eq!(
            value_ty_to_builtin_l1(NativeEnv::context_address.rty_of(), false),
            L1Ty::Scalar(ValueTy::Address)
        );
        assert_eq!(
            value_ty_to_builtin_l1(NativeCtl::intent_len.rty_of(), true),
            L1Ty::Scalar(ValueTy::U64)
        );
        assert_eq!(
            value_ty_to_builtin_l1(NativeCtl::intent_has.rty_of(), true),
            L1Ty::Scalar(ValueTy::Bool)
        );
        assert!(matches!(
            value_ty_to_builtin_l1(NativeCtl::intent_get.rty_of(), true),
            L1Ty::Dynamic
        ));
        assert!(matches!(
            value_ty_to_builtin_l1(NativeCtl::intent_new.rty_of(), true),
            L1Ty::Dynamic
        ));
        let (_, _, _, _, ty) = pick_action_func("block_height").unwrap();
        assert_eq!(
            value_ty_to_builtin_l1(ty, false),
            L1Ty::Scalar(ValueTy::U64)
        );
        let (_, _, _, _, ty) = pick_action_func("tx_main_addr").unwrap();
        assert_eq!(
            value_ty_to_builtin_l1(ty, false),
            L1Ty::Scalar(ValueTy::Address)
        );
        let (_, _, _, _, ty) = pick_action_func("balance_asset").unwrap();
        assert_eq!(
            value_ty_to_builtin_l1(ty, false),
            L1Ty::Scalar(ValueTy::U64)
        );
        let (_, _, _, _, ty) = pick_action_func("check_signature").unwrap();
        assert_eq!(
            value_ty_to_builtin_l1(ty, false),
            L1Ty::Scalar(ValueTy::Bool)
        );
        let (_, _, _, _, ty) = pick_action_func("transfer_hac_to").unwrap();
        assert_eq!(
            value_ty_to_builtin_l1(ty, false),
            L1Ty::Scalar(ValueTy::Nil)
        );
    }

    #[test]
    fn a5_framed_same_cluster_zero_byte_and_splice_exact() {
        // A5: framed `self.f(1)` against `x: u64` passes with zero extra bytes
        // (same-cluster uint->uint handled by VM cast_param).
        let framed_src = r#"
pragma fitsh 1.0.0
contract M {
    function f(x: u64) -> u64 { return x }
    function external g() -> u64 { return self.f(1) }
}
"#;
        let (c1, ..) = crate::fitshc::compile(framed_src).expect("framed self.f(1) compiles");
        let g_bytes = c1.into_sto().userfuncs[1].code_stuff.data.to_vec();
        assert!(
            !g_bytes.contains(&(Bytecode::CU64 as u8)),
            "framed same-cluster call must emit zero extra CU64 cast bytes: {g_bytes:?}"
        );

        // A5: framed cross-cluster (`bool` -> `u64`) is rejected at compile time.
        let framed_bad = r#"
pragma fitsh 1.0.0
contract M {
    function f(x: u64) -> u64 { return x }
    function external g() -> u64 { return self.f(true) }
}
"#;
        let err = crate::fitshc::compile(framed_bad)
            .err()
            .expect("framed bool->u64 must fail")
            .to_string();
        assert!(err.contains("cross-cluster"), "{err}");

        // A5: splice `d2(1)` -> error suggesting `1u64`; `d2(1u64)` -> ok.
        let splice_bad = r#"
pragma fitsh 1.0.0
contract M {
    function inline d2(x: u64) -> u64 { return x * 2 }
    function external g() -> u64 { return d2(1) }
}
"#;
        let err = crate::fitshc::compile(splice_bad)
            .err()
            .expect("splice d2(1) must fail")
            .to_string();
        assert!(err.contains("1u64"), "{err}");

        let splice_ok = r#"
pragma fitsh 1.0.0
contract M {
    function inline d2(x: u64) -> u64 { return x * 2 }
    function external g() -> u64 { return d2(1u64) }
}
"#;
        crate::fitshc::compile(splice_ok).expect("splice d2(1u64) compiles");
    }

    #[test]
    fn g8_a9_cross_contract_nominal_and_layout_fingerprint() {
        let lib_header = r#"
pragma fitsh 1.0.0
contract VecLib {
    struct Point { x: u64, y: u64 }
    function external scale(p: Point) -> bytes { return p }
}
"#;
        let headers = vec![crate::fitshc::ExternalHeader {
            name: "VecLib".to_string(),
            file: "VecLib.fitsh".to_string(),
            text: lib_header.to_string(),
        }];

        let addr1 = crate::value::ContractAddress::calculate(
            &field::Address::default(),
            &field::Uint4::from(1),
        )
        .to_addr();
        let addr2 = crate::value::ContractAddress::calculate(
            &field::Address::default(),
            &field::Uint4::from(2),
        )
        .to_addr();
        let addrs = vec![
            ("VecLib".to_string(), addr1),
            ("LegacyLib".to_string(), addr2),
        ];
        let compile_hdr = |src: &str, hdrs: &[crate::fitshc::ExternalHeader]| {
            crate::fitshc::compile_with_rv64im_flavor_at_opts(
                None,
                src,
                &[],
                &[],
                hdrs,
                false,
                &addrs,
                false,
                crate::lang::syntax::GuardLevel::L2,
                false,
                &[],
            )
        };

        // 1. Same name + identical layout -> passes.
        let ok_src = r#"
pragma fitsh 1.0.0
contract Caller {
    library [VecLib]
    struct Point { x: u64, y: u64 }
    function external run() -> bytes {
        var p = Point { x: 1, y: 2 }
        return VecLib.scale(p)
    }
}
"#;
        compile_hdr(ok_src, &headers).expect("matching nominal + layout passes");

        // 2. Cross-nominal (`Vec2` vs `Point`, same layout) -> compile error (CN24/A9).
        let cross_nom_src = r#"
pragma fitsh 1.0.0
contract Caller {
    library [VecLib]
    struct Vec2 { x: u64, y: u64 }
    function external run() -> bytes {
        var v = Vec2 { x: 1, y: 2 }
        return VecLib.scale(v)
    }
}
"#;
        let err = compile_hdr(cross_nom_src, &headers)
            .err()
            .expect("cross-nominal VecLib.scale(v) must fail")
            .to_string();
        assert!(err.contains("cross-nominal"), "{err}");

        // 3. Same name (`Point`), different layout (`u32` vs `u64`) -> compile error (G8/A9).
        let diff_layout_src = r#"
pragma fitsh 1.0.0
contract Caller {
    library [VecLib]
    struct Point { x: u32, y: u32 }
    function external run() -> bytes {
        var p = Point { x: 1, y: 2 }
        return VecLib.scale(p)
    }
}
"#;
        let err = compile_hdr(diff_layout_src, &headers)
            .err()
            .expect("same-name different-layout must fail")
            .to_string();
        assert!(err.contains("layout fingerprint"), "{err}");

        // 4. Legacy header without struct definitions -> degrades to Bytes check (passes).
        let legacy_header = r#"
pragma fitsh 1.0.0
contract LegacyLib {
    function external scale(p: bytes) -> bytes { return p }
}
"#;
        let legacy_headers = vec![crate::fitshc::ExternalHeader {
            name: "LegacyLib".to_string(),
            file: "LegacyLib.fitsh".to_string(),
            text: legacy_header.to_string(),
        }];
        let legacy_caller = r#"
pragma fitsh 1.0.0
contract Caller {
    library [LegacyLib]
    struct Point { x: u64, y: u64 }
    function external run() -> bytes {
        var p = Point { x: 1, y: 2 }
        return LegacyLib.scale(p)
    }
}
"#;
        compile_hdr(legacy_caller, &legacy_headers).expect("legacy header degrades to Bytes check");
    }

    #[test]
    fn a9_concat_ntfunc_and_action_reject_bare_ref_struct() {
        let ntfunc_bad = r#"
pragma fitsh 1.0.0
contract M {
    struct Point { x: u64, y: u64 }
    function external f() -> bytes {
        var q = ref Point { x: 1, y: 2 }
        return sha2(q)
    }
}
"#;
        let err = crate::fitshc::compile(ntfunc_bad)
            .err()
            .expect("Concat-NTFUNC must reject bare ref Point")
            .to_string();
        assert!(err.contains("non-frame flattening boundary"), "{err}");

        let ntfunc_ok = r#"
pragma fitsh 1.0.0
contract M {
    struct Point { x: u64, y: u64 }
    function external f() -> bytes {
        var q = ref Point { x: 1, y: 2 }
        return sha2(q as bytes)
    }
}
"#;
        crate::fitshc::compile(ntfunc_ok).expect("Concat-NTFUNC accepts q as bytes");
    }
}
