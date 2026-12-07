//! struct schema: declaration-time model, resolved byte layout, and the L1
//! inferred-type sideband (plan FITSH-HALF-TYPE §8.2/§8.3 D-S1/D-S7/D-S8,
//! §3.1, §3.5).
//!
//! A `struct` declaration is compile-time-only (S1: zero artifact bytes).
//! The schema turns the declared field list into a static byte layout:
//!
//! - **fixed width**: every field is a fixed-size scalar or a nested
//!   fixed-width struct; fields flatten to declaration-order BE concatenation
//!   (S8: nested fields occupy their sub-struct's width at a static offset).
//! - **variable (varlen)**: one or more direct `bytes` fields; every fixed
//!   field keeps a static offset (fixed fields concatenate first, V1), each
//!   `bytes` field is framed as `len8 ++ data` in declaration order
//!   (D-S18: single-byte length prefix, ≤255, runtime-checked by the frame's
//!   own `CU8` guard).
//!
//! Nesting law (D-S7): fixed-nests-fixed flattens; a struct with a direct
//! `bytes` field is varlen and may NOT be nested anywhere (v1 forbids
//! varlen-nesting); `ref Struct`, container and recursive fields are compile
//! errors (enforced at resolution, see [`resolve_struct`]).
//!
//! Because recursion is forbidden, the resolved schema graph is a tree: a
//! nested field carries its inner `Rc<StructSchema>` directly.

use crate::value::ValueTy;
use std::collections::HashMap;
use std::rc::Rc;
use sys::*;

/// A field's declared type: a scalar or a nested value-form struct name.
/// (Plan D-S7: `ref Struct`, `list`/`map`/`tuple` fields are rejected at
/// resolution; the reference form never nests.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructFieldTy {
    Scalar(ValueTy),
    Nested(String),
}

impl StructFieldTy {
    pub fn scalar(&self) -> Option<ValueTy> {
        match self {
            StructFieldTy::Scalar(t) => Some(*t),
            StructFieldTy::Nested(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructField {
    pub name: String,
    pub ty: StructFieldTy,
}

/// Schema-period field-count gate (CHANGES C10/D14-a): both construct forms
/// (value and `ref`) lower the field list to one packed component
/// (`PACKLIST`), and the interpreter caps a packed component at
/// `SpaceCap::compo_length` items (`vm/src/rt/cap.rs`, default 128), faulting
/// `OutOfCompoLen` beyond it. The gate therefore only rejects programs that
/// would already die at runtime. It also keeps every reference-form field
/// slot index within `u8` (`FieldBaseKind::RefItem`), closing the `idx as u8`
/// silent-truncation face at `expr.rs`.
pub const MAX_STRUCT_FIELDS: usize = 128;

/// Value-form width envelope (CHANGES C1/D2-a static half): a fixed-width
/// total length and every field offset must stay within one u8. Both are
/// compile-time constants, so an oversized fixed layout is rejected here at
/// the schema instead of being left as a runtime trap. A variable-length
/// (`bytes`) total is dynamic and stays with the runtime assembly guard
/// (D3-a); only its fixed head is known here.
pub const MAX_VALUE_WIDTH: usize = 255;

/// Fixed byte width of a scalar in the value-form buffer (`extract_bytes`
/// law: canbe.rs — Bool/U8 1, U16 2, U32 4, U64 8, U128 16, Address 21).
pub fn scalar_wire_size(ty: ValueTy) -> Option<usize> {
    Some(match ty {
        ValueTy::Bool | ValueTy::U8 => 1,
        ValueTy::U16 => 2,
        ValueTy::U32 => 4,
        ValueTy::U64 => 8,
        ValueTy::U128 => 16,
        ValueTy::Address => field::Address::SIZE,
        _ => return None,
    })
}

/// A nested fixed-width struct field with its resolved inner schema.
#[derive(Debug, Clone)]
pub struct NestedField {
    pub name: String,
    pub offset: usize,
    pub size: usize,
    pub schema: Rc<StructSchema>,
}

/// Resolved layout of a value-form struct.
#[derive(Debug, Clone)]
pub enum StructLayout {
    Fixed {
        /// Total buffer width (`SIZE == W` decode assertion).
        size: usize,
        /// Every scalar leaf with its flattened static offset (S8). Nested
        /// struct sub-fields appear under their joined path
        /// (`["b","x"]` for `r.b.x`).
        leaves: Vec<FlatLeaf>,
    },
    Varlen {
        /// Byte width of the fixed head (fixed fields, static offsets; V1:
        /// fixed-width fields concatenate first).
        head: usize,
        /// Fixed scalar leaves (offsets inside the head, nested flattened).
        leaves: Vec<FlatLeaf>,
        /// `bytes` fields in declaration order (framed `len8 ++ data`).
        vars: Vec<VarField>,
    },
}

/// One leaf of the flattened access plan: a scalar field reachable at a
/// static offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatLeaf {
    /// Field path from the outer struct (`["b","x"]` for `r.b.x`).
    pub path: Vec<String>,
    pub ty: ValueTy,
    pub offset: usize,
    pub size: usize,
}

/// One variable (`bytes`) field of a varlen struct, in declaration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarField {
    pub name: String,
    /// Number of variable fields declared BEFORE this one (the prefix-chain
    /// walk depth needed to reach its dynamic offset).
    pub var_index: usize,
}

/// A resolved value-form struct declaration.
#[derive(Debug, Clone)]
pub struct StructSchema {
    pub name: String,
    pub fields: Vec<StructField>,
    pub layout: StructLayout,
    /// Direct nested struct fields with their resolved inner schemas
    /// (declaration order).
    pub nested: Vec<NestedField>,
}

/// Result of resolving a dotted field path against a schema.
#[derive(Debug, Clone)]
pub enum PathTarget {
    /// A scalar leaf (static offset, fixed width).
    Leaf(FlatLeaf),
    /// A nested struct field (static offset + its resolved schema).
    Nested(NestedField),
    /// A variable (`bytes`) field of a varlen struct: dynamic offset; the
    /// prefix walk crosses `var_index` variable fields first.
    VarField { var_index: usize },
}

impl StructSchema {
    pub fn is_fixed(&self) -> bool {
        matches!(self.layout, StructLayout::Fixed { .. })
    }

    /// Total fixed width (None for varlen: runtime size is dynamic).
    pub fn fixed_size(&self) -> Option<usize> {
        match &self.layout {
            StructLayout::Fixed { size, .. } => Some(*size),
            StructLayout::Varlen { .. } => None,
        }
    }

    /// 0-based declaration-order index of a direct field (reference form list slot).
    pub fn field_index(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|f| f.name == name)
    }

    /// Look up a direct nested struct field by name.
    pub fn nested_field(&self, name: &str) -> Option<&NestedField> {
        self.nested.iter().find(|n| n.name == name)
    }

    /// Static lookup of a dotted field path (`b.x`) down to a scalar leaf, a
    /// whole nested struct, or a varlen `bytes` field.
    pub fn lookup_path(&self, path: &[String]) -> Option<PathTarget> {
        let (head, rest) = path.split_first()?;
        // Varlen `bytes` field?
        if let StructLayout::Varlen { vars, .. } = &self.layout {
            if rest.is_empty()
                && let Some(v) = vars.iter().find(|v| &v.name == head)
            {
                return Some(PathTarget::VarField {
                    var_index: v.var_index,
                });
            }
        }
        // Direct nested struct field?
        if let Some(n) = self.nested.iter().find(|n| &n.name == head) {
            if rest.is_empty() {
                return Some(PathTarget::Nested(n.clone()));
            }
            // Descend into the inner schema and rebase the offset.
            return match n.schema.lookup_path(rest)? {
                PathTarget::Leaf(mut l) => {
                    l.offset += n.offset;
                    let mut full = vec![head.clone()];
                    full.extend(l.path);
                    l.path = full;
                    Some(PathTarget::Leaf(l))
                }
                PathTarget::Nested(mut inner) => {
                    inner.offset += n.offset;
                    Some(PathTarget::Nested(inner))
                }
                PathTarget::VarField { .. } => None, // inner is fixed by law
            };
        }
        // Direct scalar leaf (flattened plan: `path.len() == 1` for direct,
        // longer for nested sub-fields reached without a nested hop).
        let leaves = match &self.layout {
            StructLayout::Fixed { leaves, .. } => leaves,
            StructLayout::Varlen { leaves, .. } => leaves,
        };
        if path.len() == 1
            && let Some(l) = leaves
                .iter()
                .find(|l| l.path.len() == 1 && &l.path[0] == head)
        {
            return Some(PathTarget::Leaf(l.clone()));
        }
        None
    }
}

/// Resolve one struct's declared fields against `group` (the scope's
/// already-resolved schemas). `stack` carries the in-progress chain for
/// recursion detection (D-S7: the schema graph must be acyclic).
///
/// On success also returns the zero-byte tool-side warnings produced at the
/// schema (currently the CHANGES C1/D2-a oversized-struct advisory); errors
/// carry no warnings.
pub fn resolve_struct(
    name: &str,
    fields: &[StructField],
    group: &HashMap<String, Rc<StructSchema>>,
    stack: &mut Vec<String>,
) -> Ret<(StructSchema, Vec<String>)> {
    if fields.is_empty() {
        return errf!(
            "struct '{}' cannot be empty: a struct needs at least one field (plan §8.3 D-S8)",
            name
        );
    }
    let mut seen = std::collections::HashSet::new();
    for f in fields {
        if !seen.insert(f.name.clone()) {
            return errf!("struct '{}' declares duplicate field '{}'", name, f.name);
        }
    }
    if fields.len() > MAX_STRUCT_FIELDS {
        return errf!(
            "struct '{}' declares {} fields, over the {}-field limit: construction lowers \
             the field list to one packed component (`PACKLIST`) and the interpreter caps \
             a packed component at {} items, faulting `OutOfCompoLen` at runtime — split \
             the struct or merge fields (CHANGES C10/D14-a: schema-period gate over a \
             runtime-only limit)",
            name,
            fields.len(),
            MAX_STRUCT_FIELDS,
            MAX_STRUCT_FIELDS
        );
    }
    if stack.iter().any(|n| n == name) {
        let chain: Vec<&str> = stack.iter().map(|s| s.as_str()).collect();
        return errf!(
            "recursive struct declaration detected: {} -> {} (plan §8.3 D-S7: the struct \
             schema graph must be acyclic)",
            chain.join(" -> "),
            name
        );
    }

    enum Plan {
        Fixed {
            leaf: FlatLeaf,
            inner: Option<Rc<StructSchema>>,
        },
    }

    let mut has_variable = false;
    let mut fixed_plans: Vec<Plan> = Vec::new();
    let mut var_names: Vec<String> = Vec::new();
    for f in fields {
        match &f.ty {
            StructFieldTy::Scalar(ty) => {
                if *ty == ValueTy::Bytes {
                    has_variable = true;
                    var_names.push(f.name.clone());
                    continue;
                }
                let size = scalar_wire_size(*ty).ok_or_else(|| {
                    sys::Error::normal(format!(
                        "struct '{}': field '{}' has type '{}' which has no fixed wire width \
                         (plan §8.3 D-S7: struct fields are fixed-width scalars, `bytes`, or \
                         nested fixed-width structs)",
                        name,
                        f.name,
                        ty.name()
                    ))
                })?;
                fixed_plans.push(Plan::Fixed {
                    leaf: FlatLeaf {
                        path: vec![f.name.clone()],
                        ty: *ty,
                        offset: 0,
                        size,
                    },
                    inner: None,
                });
            }
            StructFieldTy::Nested(inner_name) => {
                let Some(inner) = group.get(inner_name) else {
                    return errf!(
                        "struct '{}' nests '{}', which is not a declared struct in scope \
                         (plan §8.3 D-S7)",
                        name,
                        inner_name
                    );
                };
                if !inner.is_fixed() {
                    return errf!(
                        "struct '{}' nests '{}', which is variable-length (has a `bytes` \
                         field): variable-nests-variable is forbidden in v1 (plan §8.3 D-S7)",
                        name,
                        inner_name
                    );
                }
                let size = inner.fixed_size().unwrap_or(0);
                fixed_plans.push(Plan::Fixed {
                    leaf: FlatLeaf {
                        path: vec![f.name.clone()],
                        ty: ValueTy::Bytes,
                        offset: 0,
                        size,
                    },
                    inner: Some(inner.clone()),
                });
            }
        }
    }

    // Lay out: fixed fields first (static offsets, declaration order kept),
    // then the variable fields (V1 law, declaration order kept).
    let mut offset = 0usize;
    let mut direct_leaves: Vec<FlatLeaf> = Vec::new();
    let mut nested: Vec<NestedField> = Vec::new();
    for p in &fixed_plans {
        let Plan::Fixed { leaf, inner } = p;
        let mut l = leaf.clone();
        l.offset = offset;
        offset += l.size;
        if let Some(schema) = inner {
            nested.push(NestedField {
                name: l.path[0].clone(),
                offset: l.offset,
                size: l.size,
                schema: schema.clone(),
            });
        }
        direct_leaves.push(l);
    }

    // Flatten nested struct leaves into the access plan (S8): each inner
    // leaf appears at `outer_offset + inner_offset` under the joined path.
    // The whole-sub-struct leaf itself stays a direct leaf too. Iterate
    // `nested` (not the plans): it alone carries the rebased offset and the
    // schema, already aligned by the layout pass above — pairing the plans
    // positionally would misalign whenever a scalar field precedes a nested
    // one. Inner layouts are Fixed by the nest gate, and each inner resolved
    // AFTER its own inners (group dependency order), so one prefixing pass
    // flattens arbitrary depth transitively.
    let mut all_leaves = direct_leaves.clone();
    for inner in &nested {
        let StructLayout::Fixed { leaves, .. } = &inner.schema.layout else {
            continue; // unreachable: the nest gate rejects varlen inners
        };
        for l in leaves {
            let mut path = Vec::with_capacity(1 + l.path.len());
            path.push(inner.name.clone());
            path.extend(l.path.iter().cloned());
            all_leaves.push(FlatLeaf {
                path,
                ty: l.ty,
                offset: inner.offset + l.offset,
                size: l.size,
            });
        }
    }

    let layout = if has_variable {
        let vars = var_names
            .iter()
            .enumerate()
            .map(|(i, name)| VarField {
                name: name.clone(),
                var_index: i,
            })
            .collect();
        StructLayout::Varlen {
            head: offset,
            leaves: all_leaves,
            vars,
        }
    } else {
        StructLayout::Fixed {
            size: offset,
            leaves: all_leaves,
        }
    };

    // Width gates (CHANGES C10 item 3 + C1/D2-a static half): the value form
    // addresses its buffer in a single u8 domain, so a fixed-width total and
    // every field offset must stay within [`MAX_VALUE_WIDTH`]. Both are
    // compile-time constants — reject here at the schema instead of leaving
    // a runtime trap. A varlen (`bytes`) total is dynamic and stays with the
    // runtime assembly guard (D3-a); only the fixed head is known here, and
    // a head over the envelope gets the zero-byte oversized-struct advisory
    // (warning, not a rejection: the struct stays constructible, its frozen
    // width merely loses every load path — CHANGES C1/D2-a note).
    let mut warnings: Vec<String> = Vec::new();
    match &layout {
        StructLayout::Fixed { size, .. } if *size > MAX_VALUE_WIDTH => {
            let detail = match direct_leaves.iter().find(|l| l.offset > MAX_VALUE_WIDTH) {
                Some(l) => format!(
                    "; field '{}' starts at offset {}, over the {}-byte offset domain",
                    l.path[0], l.offset, MAX_VALUE_WIDTH
                ),
                None => {
                    match direct_leaves
                        .iter()
                        .find(|l| l.offset + l.size > MAX_VALUE_WIDTH)
                    {
                        Some(l) => format!(
                            "; field '{}' at offset {} ends at {}, over the envelope",
                            l.path[0],
                            l.offset,
                            l.offset + l.size
                        ),
                        // Unreachable: `size` is the sum of the leaf sizes,
                        // so some leaf must cross the boundary.
                        None => String::new(),
                    }
                }
            };
            return errf!(
                "struct '{}' is a fixed-width struct of {} bytes, over the {}-byte \
                 value-form envelope{}: total fixed length and every field offset must \
                 stay within {} — split the struct or move bulk fields behind `bytes` \
                 fields (CHANGES C1/D2-a: static gate over a compile-time-constant width)",
                name,
                size,
                MAX_VALUE_WIDTH,
                detail,
                MAX_VALUE_WIDTH
            );
        }
        StructLayout::Varlen { head, .. } if *head > MAX_VALUE_WIDTH => {
            warnings.push(format!(
                "struct '{}': the fixed head alone is {} bytes, over the {}-byte \
                 value-form envelope — the struct stays constructible, but its frozen / \
                 value-form width is at least {} bytes, so `as bytes` / `as {}` freeze, \
                 value-form storage and kernel-argument paths can never load it; split \
                 the struct or move bulk fields behind `bytes` fields (CHANGES C1/D2-a \
                 note: oversized struct, constructible but not freezable)",
                name, head, MAX_VALUE_WIDTH, head, name
            ));
        }
        _ => {}
    }

    Ok((
        StructSchema {
            name: name.to_string(),
            fields: fields.to_vec(),
            layout,
            nested,
        },
        warnings,
    ))
}

/// Nominal struct shape carried on function signatures / splice descriptors
/// (plan §8.2: value form `Point` vs reference form `ref Point`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StructRefShape {
    Value(String),
    Ref(String),
}

impl StructRefShape {
    pub fn name(&self) -> &str {
        match self {
            StructRefShape::Value(n) | StructRefShape::Ref(n) => n,
        }
    }

    pub fn is_ref(&self) -> bool {
        matches!(self, StructRefShape::Ref(_))
    }

    pub fn to_l1(&self, schema: Rc<StructSchema>) -> L1Ty {
        match self {
            StructRefShape::Value(_) => L1Ty::Struct(schema),
            StructRefShape::Ref(_) => L1Ty::RefStruct(schema),
        }
    }
}

/// Unresolved element/key shape for a flat container annotation in function
/// signatures / pre-scans (plan §3.1/§3.6 D9): scalar or value-form struct
/// name. Resolved to [`ContainerElemTy`] once a scope's struct schema table is
/// available.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContainerElemShape {
    Scalar(ValueTy),
    Struct(String),
}

impl ContainerElemShape {
    pub fn resolve<F>(&self, lookup: &F) -> Option<ContainerElemTy>
    where
        F: Fn(&str) -> Option<Rc<StructSchema>>,
    {
        match self {
            ContainerElemShape::Scalar(vt) => Some(ContainerElemTy::Scalar(*vt)),
            ContainerElemShape::Struct(name) => lookup(name).map(ContainerElemTy::Struct),
        }
    }

    pub fn desc(&self) -> String {
        match self {
            ContainerElemShape::Scalar(vt) => vt.name().to_string(),
            ContainerElemShape::Struct(name) => name.clone(),
        }
    }
}

/// Unresolved flat container type shape carried on function signatures and
/// splice descriptors (`list<T>` / `map<K, V>`, plan §3.6 D9). Wire type stays
/// `ValueTy::Compo`; this sideband carries compile-time-only element/key types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContainerTypeShape {
    List(ContainerElemShape),
    Map(ContainerElemShape, ContainerElemShape),
}

impl ContainerTypeShape {
    pub fn resolve_l1<F>(&self, lookup: F) -> Option<L1Ty>
    where
        F: Fn(&str) -> Option<Rc<StructSchema>>,
    {
        match self {
            ContainerTypeShape::List(elem) => elem.resolve(&lookup).map(L1Ty::List),
            ContainerTypeShape::Map(k, v) => {
                let k = k.resolve(&lookup)?;
                let v = v.resolve(&lookup)?;
                Some(L1Ty::Map(k, v))
            }
        }
    }

    pub fn desc(&self) -> String {
        match self {
            ContainerTypeShape::List(elem) => format!("list<{}>", elem.desc()),
            ContainerTypeShape::Map(k, v) => format!("map<{}, {}>", k.desc(), v.desc()),
        }
    }
}

/// Resolved element or key type of a flat container (`list<T>` / `map<K, V>`,
/// plan §3.1/§3.6 D9): non-Nil scalar or value-form struct.
#[derive(Clone, Debug)]
pub enum ContainerElemTy {
    Scalar(ValueTy),
    Struct(Rc<StructSchema>),
}

impl ContainerElemTy {
    pub fn to_l1(&self) -> L1Ty {
        match self {
            ContainerElemTy::Scalar(vt) => L1Ty::Scalar(*vt),
            ContainerElemTy::Struct(s) => L1Ty::Struct(s.clone()),
        }
    }

    pub fn exact_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (ContainerElemTy::Scalar(a), ContainerElemTy::Scalar(b)) => a == b,
            (ContainerElemTy::Struct(a), ContainerElemTy::Struct(b)) => a.name == b.name,
            _ => false,
        }
    }

    pub fn desc(&self) -> String {
        match self {
            ContainerElemTy::Scalar(t) => t.name().to_string(),
            ContainerElemTy::Struct(s) => s.name.clone(),
        }
    }

    /// Valid scalar element type for `list<T>` and value type for `map<K, V>`
    /// (plan §3.6 D9: all scalars except `Nil`).
    pub fn is_valid_elem_scalar(ty: ValueTy) -> bool {
        matches!(
            ty,
            ValueTy::Bool
                | ValueTy::U8
                | ValueTy::U16
                | ValueTy::U32
                | ValueTy::U64
                | ValueTy::U128
                | ValueTy::Bytes
                | ValueTy::Address
        )
    }

    /// Valid scalar key type for `map<K, V>` (plan §3.6 D9: `U8..U128`,
    /// `Bytes`, `Address` — `Bool`/`Nil` rejected, matching `extract_key_bytes`).
    pub fn is_valid_map_key_scalar(ty: ValueTy) -> bool {
        matches!(
            ty,
            ValueTy::U8
                | ValueTy::U16
                | ValueTy::U32
                | ValueTy::U64
                | ValueTy::U128
                | ValueTy::Bytes
                | ValueTy::Address
        )
    }
}

/// L1 inferred type sideband (plan §2.1/§3.1/§8.6 item 3). Covers scalars,
/// value-form structs (`Struct`), reference-form structs (`RefStruct`), and
/// flat typed containers (`List`/`Map`).
///
/// C2 Unknown/Opaque dichotomy (CHANGES C2, 2026-12-04):
/// - `Unknown` is reserved for **modeled-rule illegal combinations** (e.g.
///   `Point + 1`, cross-cluster operations): the sideband has a rule for the
///   shape and the operands violate it — a hard compile error at pinned /
///   exact positions.
/// - `Opaque` marks **table-unmodeled shapes** (an opcode/IR shape the L1
///   tables do not model). Opaque carries the `Dynamic` treatment everywhere:
///   it passes framed boundaries and draws the directed `as T` hint at
///   pinned/exact positions. Byte-stable: these are exactly the positions
///   `Dynamic` already occupies.
#[derive(Clone, Debug)]
pub enum L1Ty {
    /// A modeled rule violated by its operands (compile error).
    Unknown,
    /// A runtime value of no known static type.
    Dynamic,
    /// A shape the L1 tables do not model (treated exactly like `Dynamic`).
    Opaque,
    Scalar(ValueTy),
    Struct(Rc<StructSchema>),
    RefStruct(Rc<StructSchema>),
    List(ContainerElemTy),
    Map(ContainerElemTy, ContainerElemTy),
}

/// `≡` is the only equality that matters (plan §2.1); pointer equality of
/// the Rc behind `Struct`/`RefStruct` is irrelevant, the nominal name + form decides.
impl PartialEq for L1Ty {
    fn eq(&self, other: &Self) -> bool {
        self.exact_eq(other)
    }
}

impl L1Ty {
    pub fn scalar(&self) -> Option<ValueTy> {
        match self {
            L1Ty::Scalar(t) => Some(*t),
            _ => None,
        }
    }

    pub fn struct_name(&self) -> Option<&str> {
        match self {
            L1Ty::Struct(s) => Some(&s.name),
            _ => None,
        }
    }

    pub fn ref_struct_name(&self) -> Option<&str> {
        match self {
            L1Ty::RefStruct(s) => Some(&s.name),
            _ => None,
        }
    }

    pub fn is_container(&self) -> bool {
        matches!(self, L1Ty::List(_) | L1Ty::Map(_, _))
    }

    pub fn is_known(&self) -> bool {
        !matches!(self, L1Ty::Unknown | L1Ty::Dynamic | L1Ty::Opaque)
    }

    /// Exact equality `≡` (plan §2.1/§3.1): scalar same width+family; struct
    /// same nominal name and form; container same kind and exact element/key
    /// types. Dynamic/Unknown equal nothing.
    pub fn exact_eq(&self, other: &L1Ty) -> bool {
        match (self, other) {
            (L1Ty::Scalar(a), L1Ty::Scalar(b)) => a == b,
            (L1Ty::Struct(a), L1Ty::Struct(b)) => a.name == b.name,
            (L1Ty::RefStruct(a), L1Ty::RefStruct(b)) => a.name == b.name,
            (L1Ty::List(a), L1Ty::List(b)) => a.exact_eq(b),
            (L1Ty::Map(k1, v1), L1Ty::Map(k2, v2)) => k1.exact_eq(k2) && v1.exact_eq(v2),
            _ => false,
        }
    }
}

/// Resolve a whole declaration group (one scope's `name -> fields` list,
/// resolved against `outer`) into `Rc` schemas. Dependency order is found by
/// iterated resolution (forward references within the group); cycles and
/// other shape errors surface as their directed errors.
pub fn resolve_struct_group(
    decls: &[(String, Vec<StructField>)],
    outer: &HashMap<String, Rc<StructSchema>>,
) -> Ret<HashMap<String, Rc<StructSchema>>> {
    resolve_struct_group_with_warnings(decls, outer).map(|(group, _)| group)
}

/// Same as [`resolve_struct_group`], also returning the zero-byte tool-side
/// warnings gathered at the schema (CHANGES C1/D2-a oversized-struct
/// advisory). Error behavior is identical.
pub fn resolve_struct_group_with_warnings(
    decls: &[(String, Vec<StructField>)],
    outer: &HashMap<String, Rc<StructSchema>>,
) -> Ret<(HashMap<String, Rc<StructSchema>>, Vec<String>)> {
    let mut group = outer.clone();
    let mut warnings: Vec<String> = Vec::new();
    let mut pending: Vec<(String, Vec<StructField>)> = decls.to_vec();
    while !pending.is_empty() {
        let mut progressed = false;
        let mut next: Vec<(String, Vec<StructField>)> = Vec::new();
        let mut last_err: Option<Error> = None;
        for (name, fields) in &pending {
            let mut stack = Vec::new();
            match resolve_struct(name, fields, &group, &mut stack) {
                Ok((schema, ws)) => {
                    group.insert(name.clone(), Rc::new(schema));
                    warnings.extend(ws);
                    progressed = true;
                }
                Err(e) => {
                    let msg = e.to_string();
                    // A nested-name miss inside this group stays pending for
                    // the next pass (forward reference); anything else is a
                    // real error reported right away.
                    if msg.contains("is not a declared struct in scope") {
                        next.push((name.clone(), fields.clone()));
                        last_err = Some(e);
                    } else {
                        return Err(e);
                    }
                }
            }
        }
        if !progressed {
            // Nothing resolved this pass. If a remaining decl nests a name
            // that only exists among the pending decls, the "miss" is really
            // a recursion cycle (self/cross reference never satisfiable in
            // dependency order) — report it as the D-S7 recursion error.
            let pending_names: Vec<&str> = next.iter().map(|(n, _)| n.as_str()).collect();
            for (name, fields) in &next {
                for f in fields {
                    if let StructFieldTy::Nested(inner) = &f.ty
                        && pending_names.contains(&inner.as_str())
                    {
                        return errf!(
                            "recursive struct declaration detected: {} -> {} (plan §8.3 D-S7: \
                             the struct schema graph must be acyclic)",
                            name,
                            inner
                        );
                    }
                }
            }
            // Genuinely undeclared names — report the stored miss.
            return Err(last_err
                .unwrap_or_else(|| sys::Error::normal("struct group could not be resolved")));
        }
        pending = next;
    }
    Ok((group, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::ValueTy;

    fn field(name: &str, ty: StructFieldTy) -> StructField {
        StructField {
            name: name.to_string(),
            ty,
        }
    }

    fn resolve_all(decls: Vec<(&str, Vec<StructField>)>) -> HashMap<String, Rc<StructSchema>> {
        let owned: Vec<(String, Vec<StructField>)> =
            decls.into_iter().map(|(n, f)| (n.to_string(), f)).collect();
        resolve_struct_group(&owned, &HashMap::new()).unwrap()
    }

    #[test]
    fn fixed_layout_flattens_nested_offsets() {
        let g = resolve_all(vec![
            (
                "Point",
                vec![
                    field("x", StructFieldTy::Scalar(ValueTy::U64)),
                    field("y", StructFieldTy::Scalar(ValueTy::U64)),
                ],
            ),
            (
                "Rect",
                vec![
                    field("a", StructFieldTy::Nested("Point".into())),
                    field("b", StructFieldTy::Nested("Point".into())),
                ],
            ),
        ]);
        let rect = &g["Rect"];
        assert_eq!(rect.fixed_size(), Some(32));
        // Nested leaf r.b.y at 24.
        let target = rect
            .lookup_path(&["b".into(), "y".into()])
            .expect("b.y resolves");
        let PathTarget::Leaf(l) = target else {
            panic!("expected leaf");
        };
        assert_eq!((l.offset, l.size, l.ty), (24, 8, ValueTy::U64));
        // Whole nested struct.
        let target = rect.lookup_path(&["a".into()]).unwrap();
        let PathTarget::Nested(n) = target else {
            panic!("expected nested");
        };
        assert_eq!((n.offset, n.size), (0, 16));
        assert_eq!(n.schema.name, "Point");
    }

    /// Regression (M2-core slice 5): the flatten pass must iterate the
    /// aligned `nested` vec, not the plans. A scalar field BEFORE a nested
    /// one used to misalign the old positional pairing and silently drop the
    /// nested leaves from `layout.leaves` — which the framed entry guard's
    /// address sweep reads (`v.x` reads still worked via the `nested` hop,
    /// masking the loss). Also pins transitive flattening (two levels).
    #[test]
    fn flatten_keeps_nested_leaves_when_scalars_precede() {
        let g = resolve_all(vec![
            (
                "Inner",
                vec![
                    field("t", StructFieldTy::Scalar(ValueTy::U8)),
                    field("addr", StructFieldTy::Scalar(ValueTy::Address)),
                ],
            ),
            (
                "Outer",
                vec![
                    field("tag", StructFieldTy::Scalar(ValueTy::U8)),
                    field("in", StructFieldTy::Nested("Inner".into())),
                ],
            ),
            (
                "Deep",
                vec![
                    field("k", StructFieldTy::Scalar(ValueTy::U64)),
                    field("o", StructFieldTy::Nested("Outer".into())),
                ],
            ),
        ]);
        let outer = &g["Outer"];
        // tag(1) + in(22) = 23B; the nested address leaf is in the leaves.
        assert_eq!(outer.fixed_size(), Some(23));
        let leaves = match &outer.layout {
            StructLayout::Fixed { leaves, .. } => leaves,
            StructLayout::Varlen { .. } => panic!("outer is fixed"),
        };
        let addr = leaves
            .iter()
            .find(|l| l.ty == ValueTy::Address)
            .expect("nested address leaf flattened");
        assert_eq!(addr.path, vec!["in", "addr"]);
        assert_eq!(addr.offset, 1 + 1);
        // Transitive: Deep.o.in.addr flattens under the joined path.
        let deep = &g["Deep"];
        let leaves = match &deep.layout {
            StructLayout::Fixed { leaves, .. } => leaves,
            StructLayout::Varlen { .. } => panic!("deep is fixed"),
        };
        let addr = leaves
            .iter()
            .find(|l| l.ty == ValueTy::Address)
            .expect("transitive address leaf flattened");
        assert_eq!(addr.path, vec!["o", "in", "addr"]);
        assert_eq!(addr.offset, 8 + 1 + 1);
        // The access path resolves to the same rebased leaf.
        match deep.lookup_path(&["o".into(), "in".into(), "addr".into()]) {
            Some(PathTarget::Leaf(l)) => {
                assert_eq!((l.offset, l.size, l.ty), (10, 21, ValueTy::Address));
            }
            other => panic!("expected leaf, got {other:?}"),
        }
    }

    #[test]
    fn varlen_layout_frames_variables_and_keeps_fixed_offsets() {
        let g = resolve_all(vec![(
            "Token",
            vec![
                field("id", StructFieldTy::Scalar(ValueTy::U64)),
                field("name", StructFieldTy::Scalar(ValueTy::Bytes)),
                field("meta", StructFieldTy::Scalar(ValueTy::Bytes)),
            ],
        )]);
        let t = &g["Token"];
        assert!(t.is_fixed() == false);
        let StructLayout::Varlen { head, leaves, vars } = &t.layout else {
            panic!("expected varlen");
        };
        assert_eq!(*head, 8);
        assert_eq!(leaves.len(), 1);
        assert_eq!(vars.len(), 2);
        assert_eq!(vars[0].var_index, 0);
        assert_eq!(vars[1].var_index, 1);
        assert!(matches!(
            t.lookup_path(&["meta".into()]),
            Some(PathTarget::VarField { var_index: 1 })
        ));
    }

    #[test]
    fn shape_errors_are_directed() {
        let empty = resolve_struct_group(&[("E".to_string(), vec![])], &HashMap::new())
            .unwrap_err()
            .to_string();
        assert!(empty.contains("cannot be empty"), "{empty}");

        let rec = resolve_struct_group(
            &[(
                "A".to_string(),
                vec![field("a", StructFieldTy::Nested("A".into()))],
            )],
            &HashMap::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(rec.contains("recursive"), "{rec}");

        let cycle = resolve_struct_group(
            &[
                (
                    "A".to_string(),
                    vec![field("b", StructFieldTy::Nested("B".into()))],
                ),
                (
                    "B".to_string(),
                    vec![field("a", StructFieldTy::Nested("A".into()))],
                ),
            ],
            &HashMap::new(),
        );
        assert!(cycle.is_err() && cycle.unwrap_err().to_string().contains("recursive"));

        let varlen_nest = resolve_struct_group(
            &[
                (
                    "Token".to_string(),
                    vec![
                        field("id", StructFieldTy::Scalar(ValueTy::U64)),
                        field("name", StructFieldTy::Scalar(ValueTy::Bytes)),
                    ],
                ),
                (
                    "Doc".to_string(),
                    vec![field("t", StructFieldTy::Nested("Token".into()))],
                ),
            ],
            &HashMap::new(),
        );
        let e = varlen_nest.unwrap_err().to_string();
        assert!(e.contains("variable-length"), "{e}");

        let container = resolve_struct_group(
            &[(
                "Bad".to_string(),
                vec![field("items", StructFieldTy::Scalar(ValueTy::Compo))],
            )],
            &HashMap::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(container.contains("no fixed wire width"), "{container}");
    }

    #[test]
    fn forward_reference_resolves_in_dependency_order() {
        let g = resolve_all(vec![
            (
                "Rect",
                vec![field("a", StructFieldTy::Nested("Point".into()))],
            ),
            (
                "Point",
                vec![
                    field("x", StructFieldTy::Scalar(ValueTy::U64)),
                    field("y", StructFieldTy::Scalar(ValueTy::U64)),
                ],
            ),
        ]);
        assert_eq!(g["Rect"].fixed_size(), Some(16));
    }

    /// CHANGES C10/D14-a: a declaration over the packed-component cap is
    /// rejected at the schema with the directed message (the runtime would
    /// fault `OutOfCompoLen` on construction).
    #[test]
    fn field_count_over_128_is_rejected() {
        let fields: Vec<StructField> = (0..129)
            .map(|i| field(&format!("f{i}"), StructFieldTy::Scalar(ValueTy::U8)))
            .collect();
        let e = resolve_struct_group(&[("Big".to_string(), fields)], &HashMap::new())
            .unwrap_err()
            .to_string();
        assert!(e.contains("declares 129 fields"), "{e}");
        assert!(e.contains("over the 128-field limit"), "{e}");
        assert!(e.contains("OutOfCompoLen"), "{e}");
    }

    /// The cap itself is admitted (128 fields of 1 byte = 128B, within the
    /// width envelope too — this isolates the count gate from the width one).
    #[test]
    fn exactly_128_fields_resolve() {
        let fields: Vec<StructField> = (0..128)
            .map(|i| field(&format!("f{i}"), StructFieldTy::Scalar(ValueTy::U8)))
            .collect();
        let g = resolve_struct_group(&[("Max".to_string(), fields)], &HashMap::new()).unwrap();
        assert_eq!(g["Max"].fixed_size(), Some(128));
    }

    /// CHANGES C1/D2-a static half: a fixed-width total over the 255-byte
    /// value-form envelope is a compile error. 13 address fields = 273B with
    /// every field start still within the offset domain (last starts at 252),
    /// so the message reports the end-crossing field.
    #[test]
    fn fixed_width_over_255_is_rejected() {
        let fields: Vec<StructField> = (0..13)
            .map(|i| field(&format!("f{i}"), StructFieldTy::Scalar(ValueTy::Address)))
            .collect();
        let e = resolve_struct_group(&[("Wide".to_string(), fields)], &HashMap::new())
            .unwrap_err()
            .to_string();
        assert!(e.contains("fixed-width struct of 273 bytes"), "{e}");
        assert!(e.contains("field 'f12' at offset 252 ends at 273"), "{e}");
    }

    /// CHANGES C1/D2-a static half, offset facet: a field starting past the
    /// offset domain is named in the directed message. 40 u64 fields = 320B;
    /// field 32 starts at offset 256.
    #[test]
    fn field_offset_over_255_is_reported() {
        let fields: Vec<StructField> = (0..40)
            .map(|i| field(&format!("f{i}"), StructFieldTy::Scalar(ValueTy::U64)))
            .collect();
        let e = resolve_struct_group(&[("Off".to_string(), fields)], &HashMap::new())
            .unwrap_err()
            .to_string();
        assert!(e.contains("field 'f32' starts at offset 256"), "{e}");
    }

    /// CHANGES C1/D2-a note: a varlen head over the envelope gets the
    /// zero-byte oversized-struct advisory — a warning, NOT a rejection
    /// (the struct stays constructible; its frozen width loses every load
    /// path). 13 address fields (head 273B, within the 128-field cap) plus
    /// one `bytes` field.
    #[test]
    fn varlen_head_over_255_warns_but_resolves() {
        let mut fields: Vec<StructField> = (0..13)
            .map(|i| field(&format!("f{i}"), StructFieldTy::Scalar(ValueTy::Address)))
            .collect();
        fields.push(field("tail", StructFieldTy::Scalar(ValueTy::Bytes)));
        let (g, warnings) =
            resolve_struct_group_with_warnings(&[("Huge".to_string(), fields)], &HashMap::new())
                .unwrap();
        assert!(!g["Huge"].is_fixed());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("fixed head alone is 273 bytes"),
            "{}",
            warnings[0]
        );
        assert!(
            warnings[0].contains("constructible but not freezable"),
            "{}",
            warnings[0]
        );
    }

    /// A struct within both envelopes produces no warnings (the advisory is
    /// quiet for the whole existing corpus).
    #[test]
    fn normal_structs_emit_no_schema_warnings() {
        let (_, warnings) = resolve_struct_group_with_warnings(
            &[(
                "Point".to_string(),
                vec![
                    field("x", StructFieldTy::Scalar(ValueTy::U64)),
                    field("y", StructFieldTy::Scalar(ValueTy::U64)),
                ],
            )],
            &HashMap::new(),
        )
        .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}
