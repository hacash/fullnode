//! M3-container (plan §3.6 D9 / A6): flat container type annotations
//! (`list<T>`, `map<K, V>`), exact element/key/literal/builtin checking, and
//! L1 sideband propagation.
//!
//! All checks in this module are strictly compile-time and emit ZERO bytecode
//! instructions (plan D2/D9/A10). Bare `list` / `map` / `tuple` stay dynamic.

use super::expr::l1_desc;
use super::*;
use crate::ir::{ContainerElemTy, L1Ty};

/// Bare (unwrapped) container literal inspected directly from its lowered IR
/// tree (`NEWLIST` / `PACKLIST` / `NEWMAP` / `PACKMAP`) without altering the
/// IR structure or disturbing `rv64` lowering.
enum RawContainerLit<'a> {
    EmptyList,
    List(&'a [Box<dyn IRNode>]),
    EmptyMap,
    Map(&'a [Box<dyn IRNode>]),
}

fn unwrap_parens(mut node: &dyn IRNode) -> &dyn IRNode {
    while let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
        node = w.node.as_ref();
    }
    node
}

fn as_raw_container_lit(node: &dyn IRNode) -> Option<RawContainerLit<'_>> {
    let inner = unwrap_parens(node);
    // An `IRNodeTyped` wrapper carries an already-typed value (e.g. `ref Point`
    // construction, `clone(l)`, `as list<T>`) — never treat it as an untyped
    // container literal.
    if inner.as_any().downcast_ref::<IRNodeTyped>().is_some() {
        return None;
    }
    if let Some(leaf) = inner.as_any().downcast_ref::<IRNodeLeaf>() {
        return match leaf.inst {
            Bytecode::NEWLIST => Some(RawContainerLit::EmptyList),
            Bytecode::NEWMAP => Some(RawContainerLit::EmptyMap),
            _ => None,
        };
    }
    if let Some(arr) = inner.as_any().downcast_ref::<IRNodeArray>()
        && arr.inst == Bytecode::IRLIST
        && arr.subs.len() >= 2
        && let Some(pack) = arr
            .subs
            .last()
            .unwrap()
            .as_any()
            .downcast_ref::<IRNodeLeaf>()
    {
        let payload = &arr.subs[..arr.subs.len() - 2];
        match pack.inst {
            Bytecode::PACKLIST => return Some(RawContainerLit::List(payload)),
            Bytecode::PACKMAP if payload.len().is_multiple_of(2) => {
                return Some(RawContainerLit::Map(payload));
            }
            _ => {}
        }
    }
    None
}

fn container_width_hint(ty: &ContainerElemTy) -> &'static str {
    match ty {
        ContainerElemTy::Scalar(ValueTy::U8) => "u8",
        ContainerElemTy::Scalar(ValueTy::U16) => "u16",
        ContainerElemTy::Scalar(ValueTy::U32) => "u32",
        ContainerElemTy::Scalar(ValueTy::U64) => "u64",
        ContainerElemTy::Scalar(ValueTy::U128) => "u128",
        _ => "",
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

fn rank_to_uint(rank: u8) -> ValueTy {
    match rank {
        1 => ValueTy::U8,
        2 => ValueTy::U16,
        3 => ValueTy::U32,
        4 => ValueTy::U64,
        _ => ValueTy::U128,
    }
}

fn is_container_kw(tok: &Token, kw: KwTy, spelling: &str) -> bool {
    matches!(tok, Token::Keyword(k) if *k == kw)
        || matches!(tok, Token::Identifier(s) if s == spelling)
}

fn token_scalar_ty(tok: &Token) -> Option<ValueTy> {
    match tok {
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

impl Syntax {
    /// Parse a type annotation inside a function body (`var/let x: T = ...`).
    /// Unified with `parse_func::parse_type` (plan §8.6 item 2 / §3.6 D9):
    /// supports scalars, value-form `Struct`, `ref Struct`, flat `list<T>`,
    /// flat `map<K, V>`, and bare dynamic `list`/`map`/`tuple`.
    pub(super) fn parse_local_type_annotation(&mut self) -> Ret<L1Ty> {
        let Some(tok) = self.cursor.peek().cloned() else {
            return Err(self.err_here("expected type annotation after ':'"));
        };
        if matches!(tok, Token::Keyword(KwTy::Ref)) {
            self.cursor.next()?;
            let next = self.cursor.peek().cloned();
            if let Some(Token::Keyword(KwTy::List | KwTy::Map | KwTy::Tuple)) = next {
                let bad = self.cursor.next()?;
                return Err(self.err_here(format!(
                    "`ref` is exclusive to struct types: {} is already a container type \
                     (plan §8.8 C4)",
                    crate::lang::token_desc(&bad)
                )));
            }
            let Some(name) = next.as_ref().and_then(|t| t.ident_text()) else {
                return Err(self.err_here(format!(
                    "expected a declared struct name after `ref`, got {} (plan §8.8 C4)",
                    crate::lang::token_desc_opt(next.as_ref())
                )));
            };
            let name = name.to_string();
            let Some(schema) = self.struct_schema(&name) else {
                return Err(self.err_here(format!(
                    "`ref {name}`: '{name}' is not a declared struct in scope"
                )));
            };
            self.cursor.next()?;
            return Ok(L1Ty::RefStruct(schema));
        }

        let next_is_lt = matches!(self.cursor.peek_at(1), Some(Token::Operator(OpTy::LT)));
        if is_container_kw(&tok, KwTy::Tuple, "tuple") {
            self.cursor.next()?;
            if next_is_lt {
                return Err(self.err_here(
                    "`tuple<T...>` generic annotation is not supported (plan §3.6 D9): tuple \
                     remains dynamic — write plain `tuple` instead",
                ));
            }
            return Ok(L1Ty::Dynamic);
        }
        if is_container_kw(&tok, KwTy::List, "list") {
            self.cursor.next()?;
            if next_is_lt {
                return self.parse_container_type_args(KwTy::List);
            }
            return Ok(L1Ty::Dynamic);
        }
        if is_container_kw(&tok, KwTy::Map, "map") {
            self.cursor.next()?;
            if next_is_lt {
                return self.parse_container_type_args(KwTy::Map);
            }
            return Ok(L1Ty::Dynamic);
        }
        if let Some(vt) = token_scalar_ty(&tok) {
            self.cursor.next()?;
            return Ok(L1Ty::Scalar(vt));
        }
        if let Some(name) = tok.ident_text()
            && let Some(schema) = self.struct_schema(name)
        {
            self.cursor.next()?;
            return Ok(L1Ty::Struct(schema));
        }
        Err(self.err_here(format!(
            "unknown type annotation {} (supported: u8, u16, u32, u64, u128, address, \
             bytes, bool, tuple, list, map, list<T>, map<K, V>, a declared struct name, \
             `ref <StructName>`)",
            crate::lang::token_desc(&tok)
        )))
    }

    /// Parse `<T>` / `<K, V>` directly after the container keyword (`list` or
    /// `map`) has already been consumed and the cursor sits on `<`.
    /// Shared by `var/let : T` and `as list<T>` / `as map<K, V>`.
    pub(super) fn parse_container_type_args(&mut self, head: KwTy) -> Ret<L1Ty> {
        match head {
            KwTy::List => {
                self.expect_lt("list<T>")?;
                let elem = self.parse_container_elem_l1(false, "list<T>")?;
                self.expect_gt("list<T>")?;
                Ok(L1Ty::List(elem))
            }
            KwTy::Map => {
                self.expect_lt("map<K, V>")?;
                let key = self.parse_container_elem_l1(true, "map<K, V>")?;
                if !self.cursor.eat_partition(',') {
                    return Err(self.err_here(format!(
                        "expected ',' between key and value types in `map<K, V>`, got {}",
                        crate::lang::token_desc_opt(self.cursor.peek())
                    )));
                }
                let val = self.parse_container_elem_l1(false, "map<K, V>")?;
                self.expect_gt("map<K, V>")?;
                Ok(L1Ty::Map(key, val))
            }
            KwTy::Tuple => Err(self.err_here(
                "`tuple<T...>` generic annotation is not supported (plan §3.6 D9): tuple \
                 remains dynamic — write plain `tuple` instead",
            )),
            _ => Err(self.err_here("invalid container type head")),
        }
    }

    fn expect_lt(&mut self, label: &str) -> Rerr {
        match self.cursor.peek() {
            Some(Token::Operator(OpTy::LT)) => {
                self.cursor.next()?;
                Ok(())
            }
            other => Err(self.err_here(format!(
                "expected '<' in `{label}`, got {}",
                crate::lang::token_desc_opt(other)
            ))),
        }
    }

    fn expect_gt(&mut self, label: &str) -> Rerr {
        match self.cursor.peek() {
            Some(Token::Operator(OpTy::GT)) => {
                self.cursor.next()?;
                Ok(())
            }
            Some(Token::Operator(OpTy::BSHR)) => Err(self.err_here(format!(
                "unexpected '>>' closing `{label}`: nested containers are forbidden (plan §3.6 D9)"
            ))),
            Some(Token::Partition(',')) if label.starts_with("list") => Err(self.err_here(
                "`list<T>` takes exactly one element type argument (use `map<K, V>` for \
                 key-value maps, plan §3.6 D9)",
            )),
            other => Err(self.err_here(format!(
                "expected '>' to close `{label}`, got {}",
                crate::lang::token_desc_opt(other)
            ))),
        }
    }

    fn parse_container_elem_l1(
        &mut self,
        is_key: bool,
        container_label: &str,
    ) -> Ret<ContainerElemTy> {
        let role = if is_key {
            "map key"
        } else {
            "container element"
        };
        let Some(tok) = self.cursor.peek().cloned() else {
            return Err(self.err_here(format!(
                "unexpected end of input: expected {role} type inside `{container_label}`"
            )));
        };
        if matches!(tok, Token::Keyword(KwTy::Ref)) {
            let target = self
                .cursor
                .peek_at(1)
                .and_then(|t| t.ident_text())
                .unwrap_or("<Struct>");
            return Err(self.err_here(format!(
                "`ref {target}` cannot be used as a {role} type in `{container_label}`: \
                 reference-form structs are forbidden inside containers (plan §3.6 D9 — \
                 store the value form `{target}` instead)"
            )));
        }
        if is_container_kw(&tok, KwTy::List, "list")
            || is_container_kw(&tok, KwTy::Map, "map")
            || is_container_kw(&tok, KwTy::Tuple, "tuple")
        {
            return Err(self.err_here(format!(
                "nested container/tuple type {} is not allowed as a {role} in `{container_label}`: \
                 container element types are flat (plan §3.6 D9 — only scalars or value-form structs)",
                crate::lang::token_desc(&tok)
            )));
        }
        if matches!(tok, Token::Keyword(KwTy::Nil)) {
            return Err(self.err_here(format!(
                "`nil` is not a valid {role} type in `{container_label}` (plan §3.6 D9)"
            )));
        }
        if let Some(vt) = token_scalar_ty(&tok) {
            let valid = if is_key {
                ContainerElemTy::is_valid_map_key_scalar(vt)
            } else {
                ContainerElemTy::is_valid_elem_scalar(vt)
            };
            if !valid {
                return Err(self.err_here(format!(
                    "`{}` is not a valid {role} type in `{container_label}` (plan §3.6 D9{})",
                    vt.name(),
                    if is_key {
                        ": map keys must be u8..u128, bytes, address, or a value-form struct"
                    } else {
                        ""
                    }
                )));
            }
            self.cursor.next()?;
            return Ok(ContainerElemTy::Scalar(vt));
        }
        if let Some(name) = tok.ident_text() {
            let name = name.to_string();
            let Some(schema) = self.struct_schema(&name) else {
                return Err(self.err_here(format!(
                    "unknown {role} type '{name}' in `{container_label}`: expected a scalar \
                     or a declared value-form struct (plan §3.6 D9)"
                )));
            };
            self.cursor.next()?;
            return Ok(ContainerElemTy::Struct(schema));
        }
        Err(self.err_here(format!(
            "expected {role} type in `{container_label}`, got {} (plan §3.6 D9)",
            crate::lang::token_desc(&tok)
        )))
    }

    /// Check a value expression against an expected flat container type
    /// (`L1Ty::List(T)` or `L1Ty::Map(K, V)`), emitting zero bytecode (plan §3.6 D9).
    ///
    /// - Container literals (`list { .. }`, `[..]`, `map { .. }`, `new_list()`,
    ///   `new_map()`): empty literals take their type from `expected`; non-empty
    ///   literals require every element / key-value pair to be known and exact `≡`.
    /// - Non-literal expressions: must match `expected` exactly (no covariance).
    ///   `allow_dynamic_boundary = true` is used on framed function returns
    ///   (`-> list<T>` / `-> map<K, V>`) where a dynamic/unannotated `Compo`
    ///   value passes through to the runtime boundary (plan §3.4).
    pub(super) fn check_container_assign(
        &self,
        expected: &L1Ty,
        expr: &dyn IRNode,
        ctx: &str,
        allow_dynamic_boundary: bool,
    ) -> Rerr {
        if !expected.is_container() {
            return Ok(());
        }
        if let Some(lit) = as_raw_container_lit(expr) {
            return self.check_container_literal(expected, lit, ctx);
        }
        let got = self.l1_of(expr);
        if !got.is_known() {
            if allow_dynamic_boundary {
                return Ok(());
            }
            return Err(self.err_here(format!(
                "{ctx}: expects `{}`, got {} value (plan §3.6 D9: exact container match \
                 required; hint: cast with `as {}`)",
                l1_desc(expected),
                l1_desc(&got),
                l1_desc(expected),
            )));
        }
        if !got.exact_eq(expected) {
            return Err(self.err_here(format!(
                "{ctx}: expects `{}`, got `{}` (plan §3.6 D9: container types require \
                 exact match with no covariance)",
                l1_desc(expected),
                l1_desc(&got),
            )));
        }
        Ok(())
    }

    fn check_container_literal(
        &self,
        expected: &L1Ty,
        lit: RawContainerLit<'_>,
        ctx: &str,
    ) -> Rerr {
        match (expected, lit) {
            (L1Ty::List(_), RawContainerLit::EmptyList) => Ok(()),
            (L1Ty::List(elem_ty), RawContainerLit::List(elems)) => {
                for (i, item) in elems.iter().enumerate() {
                    self.check_exact_elem(
                        elem_ty,
                        item.as_ref(),
                        &format!("{ctx}: list<{}> element {i}", elem_ty.desc()),
                    )?;
                }
                Ok(())
            }
            (L1Ty::List(elem_ty), RawContainerLit::EmptyMap | RawContainerLit::Map(_)) => Err(self
                .err_here(format!(
                    "{ctx}: expects `list<{}>`, got a `map` literal (plan §3.6 D9)",
                    elem_ty.desc()
                ))),
            (L1Ty::Map(_, _), RawContainerLit::EmptyMap) => Ok(()),
            (L1Ty::Map(k_ty, v_ty), RawContainerLit::Map(items)) => {
                for pair_idx in 0..(items.len() / 2) {
                    let k = items[pair_idx * 2].as_ref();
                    let v = items[pair_idx * 2 + 1].as_ref();
                    self.check_exact_elem(
                        k_ty,
                        k,
                        &format!(
                            "{ctx}: map<{}, {}> key #{pair_idx}",
                            k_ty.desc(),
                            v_ty.desc()
                        ),
                    )?;
                    self.check_exact_elem(
                        v_ty,
                        v,
                        &format!(
                            "{ctx}: map<{}, {}> value #{pair_idx}",
                            k_ty.desc(),
                            v_ty.desc()
                        ),
                    )?;
                }
                Ok(())
            }
            (L1Ty::Map(k_ty, v_ty), RawContainerLit::EmptyList | RawContainerLit::List(_)) => {
                Err(self.err_here(format!(
                    "{ctx}: expects `map<{}, {}>`, got a `list` literal (plan §3.6 D9)",
                    k_ty.desc(),
                    v_ty.desc()
                )))
            }
            _ => Ok(()),
        }
    }

    fn check_exact_elem(&self, expected: &ContainerElemTy, node: &dyn IRNode, what: &str) -> Rerr {
        let target = expected.to_l1();
        let got = self.l1_of(node);
        if !got.is_known() {
            return Err(self.err_here(format!(
                "{what} requires exact type `{}`, got {} (plan §3.6 D9: zero implicit cast; \
                 hint: write a typed literal or `as {}`)",
                expected.desc(),
                l1_desc(&got),
                expected.desc()
            )));
        }
        if !got.exact_eq(&target) {
            let suffix = container_width_hint(expected);
            let hint = if !suffix.is_empty() {
                format!("write e.g. `1{suffix}` or `as {}`", expected.desc())
            } else {
                format!("cast explicitly with `as {}`", expected.desc())
            };
            return Err(self.err_here(format!(
                "{what} requires exact type `{}`, got `{}` (plan §3.6 D9: exact match \
                 required, zero implicit cast; hint: {hint})",
                expected.desc(),
                l1_desc(&got)
            )));
        }
        Ok(())
    }

    fn check_list_index(
        &self,
        elem_ty: &ContainerElemTy,
        idx_node: &dyn IRNode,
        what: &str,
    ) -> Rerr {
        let got = self.l1_of(idx_node);
        if got.is_known() && !got.scalar().is_some_and(|vt| vt.is_uint()) {
            return Err(self.err_here(format!(
                "{what} on `list<{}>` expects an unsigned integer index, got `{}` (plan §3.6)",
                elem_ty.desc(),
                l1_desc(&got)
            )));
        }
        Ok(())
    }

    /// Check index/key read on a typed container (`l[i]` / `m[k]` / `item_get` /
    /// `has_key` / `remove`). Bare containers pass untouched.
    pub(super) fn check_container_index_read(
        &self,
        recv_l1: &L1Ty,
        key: &dyn IRNode,
        what: &str,
    ) -> Rerr {
        match recv_l1 {
            L1Ty::List(elem_ty) => self.check_list_index(elem_ty, key, what),
            L1Ty::Map(k_ty, v_ty) => self.check_exact_elem(
                k_ty,
                key,
                &format!("{what} on `map<{}, {}>`: map key", k_ty.desc(), v_ty.desc()),
            ),
            _ => Ok(()),
        }
    }

    /// Check indexed write or compound write (`l[i] = e`, `m[k] = e`,
    /// `l[i] += v`, `m[k] += v`) against a typed container receiver (plan §3.6 D3/D4/D9).
    pub(super) fn check_container_index_write(
        &self,
        recv_l1: &L1Ty,
        val: &dyn IRNode,
        op: &Token,
    ) -> Rerr {
        let (elem_ty, label) = match recv_l1 {
            L1Ty::List(t) => (t, format!("list<{}>", t.desc())),
            L1Ty::Map(k, v) => (v, format!("map<{}, {}>", k.desc(), v.desc())),
            _ => return Ok(()),
        };
        if *op == Token::Keyword(KwTy::Assign) {
            return self.check_exact_elem(elem_ty, val, &format!("`{label}` item assignment"));
        }
        // Compound assignment (`+=`, `-=`, `*=`, `/=`): element must be uint
        // and `max(elem_width, rhs_width) ≡ elem_width` (D3/D4).
        let Some(elem_vt) = elem_ty.to_l1().scalar().filter(|vt| vt.is_uint()) else {
            return Err(self.err_here(format!(
                "compound assignment on `{label}` requires a uint element type, but element \
                 type is `{}` (plan §3.6/§3.8 D4)",
                elem_ty.desc()
            )));
        };
        let rhs_l1 = self.l1_of(val);
        let Some(rhs_vt) = rhs_l1.scalar().filter(|vt| vt.is_uint()) else {
            return Err(self.err_here(format!(
                "compound assignment on `{label}` requires a known uint RHS, got `{}` \
                 (plan §3.6/D3)",
                l1_desc(&rhs_l1)
            )));
        };
        let ew = uint_width_rank(elem_vt);
        let rw = uint_width_rank(rhs_vt);
        if ew.max(rw) != ew {
            return Err(self.err_here(format!(
                "compound assignment on `{label}` widens `{}` with `{}` to `{}`, which does \
                 not match `{}` exactly (plan §3.6/D3-D4)",
                elem_vt.name(),
                rhs_vt.name(),
                rank_to_uint(ew.max(rw)).name(),
                elem_vt.name()
            )));
        }
        Ok(())
    }

    /// Check container IR-builtin calls (`append`, `insert`, `item_set`,
    /// `item_get`, `has_key`, `remove`, `keys`, `values`, `take_first`,
    /// `take_last`, `clone`, `clear`, `merge`) when arg0 is a typed `list<T>`
    /// or `map<K, V>`. Returns the inferred return `L1Ty` (if any) for L1
    /// sideband propagation; returns `Ok(None)` for bare/untyped containers.
    pub(super) fn check_container_ir_func(
        &self,
        id: &str,
        argvs: &[Box<dyn IRNode>],
    ) -> Ret<Option<L1Ty>> {
        let Some(first) = argvs.first() else {
            return Ok(None);
        };
        let recv_l1 = self.l1_of(first.as_ref());
        if !recv_l1.is_container() {
            return Ok(None);
        }
        match id {
            "append" => match &recv_l1 {
                L1Ty::List(elem) => {
                    if argvs.len() == 2 {
                        self.check_exact_elem(
                            elem,
                            argvs[1].as_ref(),
                            &format!("append() on `list<{}>`: element", elem.desc()),
                        )?;
                    }
                    Ok(Some(recv_l1))
                }
                L1Ty::Map(k, v) => Err(self.err_here(format!(
                    "`append()` requires a `list`, got `map<{}, {}>` (use `insert(m, k, v)` \
                     for maps, plan §3.6)",
                    k.desc(),
                    v.desc()
                ))),
                _ => Ok(None),
            },
            "insert" | "item_set" => {
                if argvs.len() == 3 {
                    self.check_container_index_read(&recv_l1, argvs[1].as_ref(), id)?;
                    let elem = match &recv_l1 {
                        L1Ty::List(t) => t,
                        L1Ty::Map(_, v) => v,
                        _ => unreachable!(),
                    };
                    self.check_exact_elem(
                        elem,
                        argvs[2].as_ref(),
                        &format!("{id}() on `{}`: value", l1_desc(&recv_l1)),
                    )?;
                }
                Ok(Some(recv_l1))
            }
            "item_get" => {
                if argvs.len() == 2 {
                    self.check_container_index_read(&recv_l1, argvs[1].as_ref(), "item_get()")?;
                }
                // `l1_of` already infers `T` / `V` directly from `IRNodeDouble(ITEMGET)`,
                // so we keep `ITEMGET` unwrapped (preserving `item_get(l, i) = v` targets).
                Ok(None)
            }
            "has_key" => {
                if argvs.len() == 2 {
                    self.check_container_index_read(&recv_l1, argvs[1].as_ref(), "has_key()")?;
                }
                Ok(Some(L1Ty::Scalar(ValueTy::Bool)))
            }
            "remove" => {
                if argvs.len() == 2 {
                    self.check_container_index_read(&recv_l1, argvs[1].as_ref(), "remove()")?;
                }
                Ok(Some(recv_l1))
            }
            "keys" => match &recv_l1 {
                L1Ty::Map(_, _) => Ok(Some(L1Ty::List(ContainerElemTy::Scalar(ValueTy::Bytes)))),
                L1Ty::List(elem) => Err(self.err_here(format!(
                    "`keys()` requires a `map`, got `list<{}>` (plan §3.6)",
                    elem.desc()
                ))),
                _ => Ok(None),
            },
            "values" => match &recv_l1 {
                L1Ty::Map(_, v) => Ok(Some(L1Ty::List(v.clone()))),
                L1Ty::List(elem) => Err(self.err_here(format!(
                    "`values()` requires a `map`, got `list<{}>` (plan §3.6)",
                    elem.desc()
                ))),
                _ => Ok(None),
            },
            "take_first" | "take_last" => match &recv_l1 {
                L1Ty::List(elem) => Ok(Some(elem.to_l1())),
                L1Ty::Map(k, v) => Err(self.err_here(format!(
                    "`{id}()` requires a `list`, got `map<{}, {}>` (plan §3.6)",
                    k.desc(),
                    v.desc()
                ))),
                _ => Ok(None),
            },
            "clone" | "clear" => Ok(Some(recv_l1)),
            "merge" => {
                if argvs.len() == 2 {
                    self.check_container_assign(&recv_l1, argvs[1].as_ref(), "merge()", false)?;
                }
                Ok(Some(recv_l1))
            }
            "item_concat" => match &recv_l1 {
                L1Ty::List(_) => Ok(Some(L1Ty::Scalar(ValueTy::Bytes))),
                L1Ty::Map(k, v) => Err(self.err_here(format!(
                    "`item_concat()` requires a `list`, got `map<{}, {}>` (plan §3.6)",
                    k.desc(),
                    v.desc()
                ))),
                _ => Ok(None),
            },
            _ => Ok(None),
        }
    }
}
