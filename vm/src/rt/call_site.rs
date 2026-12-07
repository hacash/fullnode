use crate::value::ContractAddress;
use field::Address;

use super::{
    Bytecode, EffectMode, FN_SIGN_WIDTH, FnSign, FrameBindings, ItrErr, ItrErrCode, MapItrErr,
    VmrtRes, checked_func_sign,
};

pub const CALL_BODY_WIDTH: usize = 6;
pub const SPLICE_BODY_WIDTH: usize = 5;

const CALL_TARGET_MASK: u8 = 0b0000_0111;
const CALL_EFFECT_MASK: u8 = 0b0001_1000;
const CALL_RESERVED_MASK: u8 = 0b1110_0000;
const SHORT_CALL_BODY_WIDTH: usize = FN_SIGN_WIDTH;
const SHORT_LIB_CALL_BODY_WIDTH: usize = 1 + FN_SIGN_WIDTH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallTarget {
    This,
    Self_,
    Upper,
    Super,
    Ext(u8),
    Use(u8),
}

/// Canonical parameter/return type carried in `FnShapeEntry` for compile-time
/// framed-call checking (plan §3.4 / G8 / A5 / A9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderParamTy {
    Scalar(crate::value::ValueTy),
    Struct {
        name: String,
        /// Canonical layout fingerprint of the struct definition in the
        /// declaring contract (`None` for legacy headers without struct table).
        fingerprint: Option<[u8; 32]>,
    },
    RefStruct {
        name: String,
        fingerprint: Option<[u8; 32]>,
    },
    /// Flat container parameter/return (`list<T>` / `map<K, V>`, plan §3.6 D9).
    /// Wire stays `Compo`; compile-time call-site checks enforce exact match.
    Container(crate::ir::ContainerTypeShape),
    Dynamic,
}

/// Canonical layout fingerprint of a `StructSchema`: SHA-256 (`sys::calculate_hash`)
/// of the domain-separated field sequence `(name, ty, width)` (plan G8 / A9).
/// Intentionally excludes the top-level struct name so nominal equality is
/// checked separately from structural layout equality.
pub fn struct_layout_fingerprint(schema: &crate::ir::StructSchema) -> [u8; 32] {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"fitsh.struct.layout.v1\0");
    buf.push(u8::from(schema.is_fixed()));
    buf.extend_from_slice(&(schema.fields.len() as u32).to_be_bytes());
    for f in &schema.fields {
        buf.extend_from_slice(&(f.name.len() as u32).to_be_bytes());
        buf.extend_from_slice(f.name.as_bytes());
        match &f.ty {
            crate::ir::StructFieldTy::Scalar(vt) => {
                buf.push(0u8);
                buf.push(*vt as u8);
                let width: u32 = match vt {
                    crate::value::ValueTy::Bool | crate::value::ValueTy::U8 => 1,
                    crate::value::ValueTy::U16 => 2,
                    crate::value::ValueTy::U32 => 4,
                    crate::value::ValueTy::U64 => 8,
                    crate::value::ValueTy::U128 => 16,
                    crate::value::ValueTy::Address => 21,
                    _ => 0,
                };
                buf.extend_from_slice(&width.to_be_bytes());
            }
            crate::ir::StructFieldTy::Nested(nested_name) => {
                buf.push(1u8);
                buf.extend_from_slice(&(nested_name.len() as u32).to_be_bytes());
                buf.extend_from_slice(nested_name.as_bytes());
                if let Some(nf) = schema.nested.iter().find(|n| n.name == f.name) {
                    let sub_fp = struct_layout_fingerprint(&nf.schema);
                    buf.extend_from_slice(&sub_fp);
                }
            }
        }
    }
    sys::calculate_hash(&buf)
}

/// How a contract function declared its parameters (T4). FitSH compilation
/// pre-scans every plain function of the contract so call sites can compare
/// their argument count against the declaration, regardless of definition
/// order. `Untyped` parameters compile to the `()` signature plus a
/// `param { .. }` prelude, so their declared count is not enforced at the
/// signature level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnShapeEntry {
    pub name: String,
    pub shape: FnParamShape,
    /// Declared parameter types in declaration order (empty for untyped /
    /// zero-arg / legacy headers).
    pub param_tys: Vec<HeaderParamTy>,
    /// Declared return type (`None` if omitted / legacy header).
    pub ret_ty: Option<HeaderParamTy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FnParamShape {
    /// `()` — no parameters; the call data is popped. Calling it with
    /// arguments compiles (the data is discarded) but warns.
    Zero,
    /// Every parameter declared `name: type`; `n` is the parameter count.
    Typed(usize),
    /// Every parameter omitted its type; `n` is the parameter count. One
    /// untyped parameter accepts any call data; several constrain the count
    /// through the UNPACK prelude only.
    Untyped(usize),
}

/// Signatures of one externally supplied header file (`<Name>.fitsh`, T3):
/// only the contract name, the plain/rv64im function declarations and the
/// referenced library names are read — bodies are never compiled. Built by
/// `vm::fitshc::collect::scan_header_signatures` from text the CLI read;
/// the vm itself touches no file system.
#[derive(Debug, Clone, Default)]
pub struct HeaderSigTable {
    /// The `contract <Name>` the header declares (must equal the name the
    /// entry references it by).
    pub contract_name: String,
    /// Declared functions by selector (same key as `HeaderCallTable::
    /// own_funcs`, so call sites check name and arity from the selector
    /// alone). Abstract hooks are not callable from source and are skipped.
    pub funcs: std::collections::HashMap<FnSign, FnShapeEntry>,
    /// Library names the header itself references (`library [A, B]`),
    /// for cycle detection between headers.
    pub lib_refs: Vec<String>,
    /// Struct definitions declared in this header: `name -> layout fingerprint`
    /// (G8 / A9). Empty for legacy headers without struct declarations.
    pub struct_fingerprints: std::collections::HashMap<String, [u8; 32]>,
}

/// Everything a call site needs to check a named selector against (T3):
/// this contract's own functions (rv64im included), the directly inherited
/// contracts and directly declared libraries whose headers were loaded.
/// `enabled` is false on every non-contract path (library payloads,
/// decompile-recompile, rv64im kernel bodies), so those callers see no
/// behavior change. C2/G3 narrows what `enabled` gates: only the
/// header-derived NAME checks read it — the ARGUMENT checks (framed call
/// types, arity) follow the signature tables themselves, so an
/// own-functions-only contract checks its call sites with the switch off
/// too.
#[derive(Debug, Clone, Default)]
pub struct HeaderCallTable {
    /// Whether the header-derived name checks run (fitshc contract
    /// compilation through `parse_top_level` only). C2/G3: argument checks
    /// no longer read this flag — they arm on table data.
    pub enabled: bool,
    /// This contract's own functions by selector, rv64im declarations
    /// included (so `self::<kernel>` calls are not misreported).
    pub own_funcs: std::collections::HashMap<FnSign, FnShapeEntry>,
    /// Struct return shapes of this contract's own functions (M2-core L1
    /// sideband: `var m = self.midpoint(p, q)` carries `Struct`/`RefStruct`).
    pub own_ret_structs: std::collections::HashMap<FnSign, crate::ir::StructRefShape>,
    /// Struct parameter shapes of this contract's own functions (M2-core L1
    /// sideband: framed self-calls reject cross-form / cross-nominal args).
    pub own_param_structs:
        std::collections::HashMap<FnSign, Vec<Option<crate::ir::StructRefShape>>>,
    /// Flat container return shapes of this contract's own functions
    /// (M3-container L1 sideband: `var l = self.make()` carries `List`/`Map`).
    pub own_ret_containers: std::collections::HashMap<FnSign, crate::ir::ContainerTypeShape>,
    /// Flat container parameter shapes of this contract's own functions
    /// (M3-container L1 sideband: framed calls check exact container match).
    pub own_param_containers:
        std::collections::HashMap<FnSign, Vec<Option<crate::ir::ContainerTypeShape>>>,
    /// Directly inherited contract names in declaration order, headers or
    /// not (an `inherit` without a header just contributes no signatures).
    pub parents: Vec<String>,
    /// Header signature tables of those parents that have one.
    pub parent_tables: std::collections::HashMap<String, HeaderSigTable>,
    /// Whether every entry in `parents` had a loadable header. Name checks
    /// against the parent set are skipped while this is false (a missing
    /// header must not fabricate "not found" errors).
    pub parents_complete: bool,
    /// Header signature tables of the directly declared libraries that have
    /// one, keyed by library name.
    pub lib_tables: std::collections::HashMap<String, HeaderSigTable>,
}

impl HeaderCallTable {
    /// CHANGES C8 (D8-a): whether the check engine has ANY table it could
    /// consult — the injection gate in `compile_body` arms when the feature
    /// master switch is on (`enabled`), when this predicate holds, or (C2/
    /// G3) when `own_funcs` is non-empty, so a caller without its own
    /// struct/container signatures still gets framed checks (same-cluster /
    /// nominal / fingerprint / container-exact) against the parent /
    /// library tables it does carry (plan A5/A9: check coverage must not
    /// depend on the caller itself using type syntax), and every typed
    /// own-function call site is checked with the master switch off
    /// (C2/G3: argument checks follow the signature table). `own_funcs` is
    /// deliberately NOT part of THIS predicate (it would pin it open for
    /// every contract); the G3 arm reads it separately at the gate.
    pub fn has_lookup_tables(&self) -> bool {
        !self.own_ret_structs.is_empty()
            || !self.own_param_structs.is_empty()
            || !self.own_ret_containers.is_empty()
            || !self.own_param_containers.is_empty()
            || !self.parent_tables.is_empty()
            || !self.lib_tables.is_empty()
    }

    /// The first parent (in `inherit` order) whose header declares `sign`.
    pub fn parent_declaring(&self, sign: FnSign) -> Option<(&str, &FnShapeEntry)> {
        self.parents.iter().find_map(|p| {
            self.parent_tables
                .get(p)
                .and_then(|t| t.funcs.get(&sign).map(|e| (p.as_str(), e)))
        })
    }

    /// Whether any parent's header declares `sign`.
    pub fn any_parent_declares(&self, sign: FnSign) -> bool {
        self.parent_tables
            .values()
            .any(|t| t.funcs.contains_key(&sign))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallSpec {
    Invoke {
        target: CallTarget,
        effect: EffectMode,
        selector: FnSign,
    },
    Splice {
        lib: u8,
        selector: FnSign,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorSource {
    StateThis,
    CodeOwner,
    Lib(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateSet {
    AnchorOnly,
    ParentsOnly,
    AnchorAndParents,
}

impl CallSpec {
    fn anchor_semantics(&self) -> (AnchorSource, CandidateSet) {
        match *self {
            Self::Invoke {
                target: CallTarget::This,
                ..
            } => (AnchorSource::StateThis, CandidateSet::AnchorAndParents),
            Self::Invoke {
                target: CallTarget::Self_,
                ..
            } => (AnchorSource::CodeOwner, CandidateSet::AnchorOnly),
            Self::Invoke {
                target: CallTarget::Upper,
                ..
            } => (AnchorSource::CodeOwner, CandidateSet::AnchorAndParents),
            Self::Invoke {
                target: CallTarget::Super,
                ..
            } => (AnchorSource::CodeOwner, CandidateSet::ParentsOnly),
            Self::Invoke {
                target: CallTarget::Ext(lib),
                ..
            } => (AnchorSource::Lib(lib), CandidateSet::AnchorAndParents),
            Self::Invoke {
                target: CallTarget::Use(lib),
                ..
            } => (AnchorSource::Lib(lib), CandidateSet::AnchorOnly),
            Self::Splice { lib, .. } => (AnchorSource::Lib(lib), CandidateSet::AnchorOnly),
        }
    }

    pub const fn invoke(target: CallTarget, effect: EffectMode, selector: FnSign) -> Self {
        Self::Invoke {
            target,
            effect,
            selector,
        }
    }

    pub const fn splice(lib: u8, selector: FnSign) -> Self {
        Self::Splice { lib, selector }
    }

    pub const fn selector(&self) -> FnSign {
        match *self {
            Self::Invoke { selector, .. } | Self::Splice { selector, .. } => selector,
        }
    }

    pub const fn callee_effect(&self, current: EffectMode) -> EffectMode {
        match *self {
            Self::Invoke { effect, .. } => effect,
            Self::Splice { .. } => current,
        }
    }

    pub fn resolve_anchor(&self, bindings: &FrameBindings) -> VmrtRes<ContractAddress> {
        self.resolve_anchor_from(
            bindings.this_contract.as_ref(),
            bindings.code_contract.as_ref(),
            &bindings.lib_table,
        )
    }

    pub fn resolve_anchor_from(
        &self,
        this_contract: Option<&ContractAddress>,
        code_contract: Option<&ContractAddress>,
        lib_table: &[Address],
    ) -> VmrtRes<ContractAddress> {
        use ItrErrCode::*;
        let (src, _) = self.anchor_semantics();
        match src {
            AnchorSource::StateThis => this_contract
                .cloned()
                .ok_or_else(|| ItrErr::code(CallInvalid)),
            AnchorSource::CodeOwner => code_contract
                .cloned()
                .ok_or_else(|| ItrErr::code(CallInvalid)),
            AnchorSource::Lib(lib) => {
                let libidx = lib as usize;
                if libidx >= lib_table.len() {
                    return itr_err_code!(CallLibIdxOverflow);
                }
                ContractAddress::from_addr(lib_table[libidx]).map_ire(ContractAddrErr)
            }
        }
    }

    pub fn resolve_candidates(
        &self,
        anchor: &ContractAddress,
        parents: &[ContractAddress],
    ) -> Vec<ContractAddress> {
        let (_, set) = self.anchor_semantics();
        match set {
            CandidateSet::AnchorOnly => vec![*anchor],
            CandidateSet::ParentsOnly => parents.to_vec(),
            CandidateSet::AnchorAndParents => {
                let mut out = Vec::with_capacity(1 + parents.len());
                out.push(*anchor);
                out.extend(parents.iter().cloned());
                out
            }
        }
    }

    pub fn needs_inherit_chain(&self) -> bool {
        let (_, set) = self.anchor_semantics();
        matches!(
            set,
            CandidateSet::ParentsOnly | CandidateSet::AnchorAndParents
        )
    }

    pub fn lib_index(&self) -> Option<u8> {
        let (src, _) = self.anchor_semantics();
        match src {
            AnchorSource::Lib(l) => Some(l),
            _ => None,
        }
    }

    pub const fn requires_external_visibility(&self) -> bool {
        matches!(
            *self,
            Self::Invoke {
                target: CallTarget::Ext(_),
                effect: EffectMode::Edit,
                ..
            }
        )
    }

    pub const fn switches_context(&self) -> bool {
        matches!(
            *self,
            Self::Invoke {
                target: CallTarget::Ext(_),
                ..
            }
        )
    }

    pub const fn callext(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Ext(libidx), EffectMode::Edit, selector)
    }

    pub const fn callextview(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Ext(libidx), EffectMode::View, selector)
    }

    pub const fn callextpure(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Ext(libidx), EffectMode::Pure, selector)
    }

    pub const fn calluseview(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Use(libidx), EffectMode::View, selector)
    }

    pub const fn callusepure(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Use(libidx), EffectMode::Pure, selector)
    }

    pub const fn callthis(selector: FnSign) -> Self {
        Self::invoke(CallTarget::This, EffectMode::Edit, selector)
    }

    pub const fn callself(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Self_, EffectMode::Edit, selector)
    }

    pub const fn callupper(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Upper, EffectMode::Edit, selector)
    }

    pub const fn callsuper(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Super, EffectMode::Edit, selector)
    }

    pub const fn callselfview(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Self_, EffectMode::View, selector)
    }

    pub const fn callselfpure(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Self_, EffectMode::Pure, selector)
    }

    pub const fn codecall(libidx: u8, selector: FnSign) -> Self {
        Self::splice(libidx, selector)
    }
}

fn decode_call_target(tag: u8, arg: u8) -> VmrtRes<CallTarget> {
    Ok(match tag {
        0..=3 => {
            if arg != 0 {
                return itr_err_code!(ItrErrCode::CallInvalid);
            }
            match tag {
                0 => CallTarget::This,
                1 => CallTarget::Self_,
                2 => CallTarget::Upper,
                3 => CallTarget::Super,
                _ => unreachable!(),
            }
        }
        4 => CallTarget::Ext(arg),
        5 => CallTarget::Use(arg),
        _ => return itr_err_code!(ItrErrCode::CallInvalid),
    })
}

fn encode_call_target(target: CallTarget) -> (u8, u8) {
    match target {
        CallTarget::This => (0, 0),
        CallTarget::Self_ => (1, 0),
        CallTarget::Upper => (2, 0),
        CallTarget::Super => (3, 0),
        CallTarget::Ext(idx) => (4, idx),
        CallTarget::Use(idx) => (5, idx),
    }
}

fn decode_short_call_body(s: &[u8], target: CallTarget, effect: EffectMode) -> VmrtRes<CallSpec> {
    if s.len() != SHORT_CALL_BODY_WIDTH {
        return itr_err!(ItrErrCode::CastParamFail, "call shortcut body size invalid");
    }
    Ok(CallSpec::invoke(target, effect, checked_func_sign(s)?))
}

fn decode_short_indexed_call_body(
    s: &[u8],
    effect: EffectMode,
    target: fn(u8) -> CallTarget,
) -> VmrtRes<CallSpec> {
    if s.len() != SHORT_LIB_CALL_BODY_WIDTH {
        return itr_err!(ItrErrCode::CastParamFail, "call shortcut body size invalid");
    }
    Ok(CallSpec::invoke(
        target(s[0]),
        effect,
        checked_func_sign(&s[1..])?,
    ))
}

fn encode_short_call_body(selector: FnSign) -> Vec<u8> {
    selector.to_vec()
}

fn encode_short_lib_call_body(lib: u8, selector: FnSign) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + FN_SIGN_WIDTH);
    out.push(lib);
    out.extend_from_slice(&selector);
    out
}

pub fn encode_call_body(
    target: CallTarget,
    effect: EffectMode,
    selector: FnSign,
) -> [u8; CALL_BODY_WIDTH] {
    let (tag, arg) = encode_call_target(target);
    let mut out = [0u8; CALL_BODY_WIDTH];
    out[0] = tag
        | match effect {
            EffectMode::Edit => 0,
            EffectMode::View => 0b0000_1000,
            EffectMode::Pure => 0b0001_0000,
        };
    out[1] = arg;
    out[2..6].copy_from_slice(&selector);
    out
}

pub fn encode_splice_body(lib: u8, selector: FnSign) -> [u8; SPLICE_BODY_WIDTH] {
    let mut out = [0u8; SPLICE_BODY_WIDTH];
    out[0] = lib;
    out[1..].copy_from_slice(&selector);
    out
}

pub fn decode_user_call_site(inst: Bytecode, s: &[u8]) -> VmrtRes<CallSpec> {
    match inst {
        Bytecode::CODE_CALL => decode_splice_body(s),
        Bytecode::CALL => decode_call_body(s),
        Bytecode::CALLEXT => decode_short_indexed_call_body(s, EffectMode::Edit, CallTarget::Ext),
        Bytecode::CALLEXTVIEW => {
            decode_short_indexed_call_body(s, EffectMode::View, CallTarget::Ext)
        }
        Bytecode::CALLUSEVIEW => {
            decode_short_indexed_call_body(s, EffectMode::View, CallTarget::Use)
        }
        Bytecode::CALLUSEPURE => {
            decode_short_indexed_call_body(s, EffectMode::Pure, CallTarget::Use)
        }
        Bytecode::CALLTHIS => decode_short_call_body(s, CallTarget::This, EffectMode::Edit),
        Bytecode::CALLSELF => decode_short_call_body(s, CallTarget::Self_, EffectMode::Edit),
        Bytecode::CALLSUPER => decode_short_call_body(s, CallTarget::Super, EffectMode::Edit),
        Bytecode::CALLSELFVIEW => decode_short_call_body(s, CallTarget::Self_, EffectMode::View),
        Bytecode::CALLSELFPURE => decode_short_call_body(s, CallTarget::Self_, EffectMode::Pure),
        _ => itr_err_code!(ItrErrCode::CallInvalid),
    }
}

pub fn encode_user_call_site(call: CallSpec) -> (Bytecode, Vec<u8>) {
    match call {
        CallSpec::Splice { lib, selector } => (
            Bytecode::CODE_CALL,
            encode_splice_body(lib, selector).to_vec(),
        ),
        CallSpec::Invoke {
            target,
            effect,
            selector,
        } => match (target, effect) {
            (CallTarget::This, EffectMode::Edit) => {
                (Bytecode::CALLTHIS, encode_short_call_body(selector))
            }
            (CallTarget::Self_, EffectMode::Edit) => {
                (Bytecode::CALLSELF, encode_short_call_body(selector))
            }
            (CallTarget::Super, EffectMode::Edit) => {
                (Bytecode::CALLSUPER, encode_short_call_body(selector))
            }
            (CallTarget::Self_, EffectMode::View) => {
                (Bytecode::CALLSELFVIEW, encode_short_call_body(selector))
            }
            (CallTarget::Self_, EffectMode::Pure) => {
                (Bytecode::CALLSELFPURE, encode_short_call_body(selector))
            }
            (CallTarget::Ext(lib), EffectMode::Edit) => {
                (Bytecode::CALLEXT, encode_short_lib_call_body(lib, selector))
            }
            (CallTarget::Ext(lib), EffectMode::View) => (
                Bytecode::CALLEXTVIEW,
                encode_short_lib_call_body(lib, selector),
            ),
            (CallTarget::Use(lib), EffectMode::View) => (
                Bytecode::CALLUSEVIEW,
                encode_short_lib_call_body(lib, selector),
            ),
            (CallTarget::Use(lib), EffectMode::Pure) => (
                Bytecode::CALLUSEPURE,
                encode_short_lib_call_body(lib, selector),
            ),
            _ => (
                Bytecode::CALL,
                encode_call_body(target, effect, selector).to_vec(),
            ),
        },
    }
}

pub fn decode_call_body(s: &[u8]) -> VmrtRes<CallSpec> {
    if s.len() != CALL_BODY_WIDTH {
        return itr_err!(ItrErrCode::CastParamFail, "call body size invalid");
    }
    let flags = s[0];
    if flags & CALL_RESERVED_MASK != 0 {
        return itr_err_code!(ItrErrCode::CallInvalid);
    }
    let effect = match (flags & CALL_EFFECT_MASK) >> 3 {
        0 => EffectMode::Edit,
        1 => EffectMode::View,
        2 => EffectMode::Pure,
        _ => return itr_err_code!(ItrErrCode::CallInvalid),
    };
    let call = CallSpec::invoke(
        decode_call_target(flags & CALL_TARGET_MASK, s[1])?,
        effect,
        checked_func_sign(&s[2..6])?,
    );
    Ok(call)
}

pub const fn is_user_call_inst(inst: Bytecode) -> bool {
    matches!(
        inst,
        Bytecode::CODE_CALL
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
    )
}

pub fn decode_splice_body(s: &[u8]) -> VmrtRes<CallSpec> {
    if s.len() != SPLICE_BODY_WIDTH {
        return itr_err!(ItrErrCode::CastParamFail, "splice body size invalid");
    }
    Ok(CallSpec::splice(s[0], checked_func_sign(&s[1..])?))
}
