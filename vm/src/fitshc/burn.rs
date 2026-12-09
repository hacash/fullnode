//! C9 burn-infrastructure core (plan C9 tasks 1 / 3 / 4 / 5 / 6).
//!
//! Source compiles ONCE into a template; a burn rewrites the template's
//! constant slots and address slots per a binding table and fixes up every
//! cross-slot jump displacement. The product must stay byte-identical to a
//! full recompile with the same bindings (the differential tests pin that).
//!
//! Everything here is a pure function: bytes and tables in, bytes and tables
//! out, no file system, no process state. The node NEVER executes a burn —
//! this library exists for the `fitshc` toolchain (build / deploy / burn /
//! test frontend), which owns binding resolution (plan C9 task 9), emission
//! of the relocation tables (plan C9 task 2), and all commands (plan C9
//! task 12). This batch ships the core + the gates WITHOUT any wiring.
//!
//! Invariants the whole design rests on:
//! - A burn ALWAYS starts from the pristine template (never stacks onto a
//!   previously burned artifact).
//! - A region is a whole `push + cast chain` (one named-const reference site);
//!   region boundaries sit on instruction boundaries.
//! - The only jump form a burnable function may contain is the relative long
//!   family (`JMPSL` / `BRSL` / `BRSLN`, [`crate::rt::is_burnable_jump`]);
//!   absolute (`JMPL` / `BRL`) and short (`JMPS` / `BRS`) forms make the
//!   function non-burnable (plan C9 task 2 whitelist).
//! - New displacement = template displacement + Σ (per-region sign
//!   coefficient × region length delta); outside `i16` the burn is refused.
//! - After patching, every changed function re-runs
//!   [`crate::rt::verify_bytecodes`] and the function-size capacity check.

use std::collections::BTreeMap;

use field::{Address, BytesW2};
use sys::*;

use crate::contract::{ContractAddrListW1, ContractSto};
use crate::fitshc::lockscript::{CompiledLockscript, PendingLockscriptLeaf, finish_lockscript};
use crate::fitshc::state::ConstOverride;
use crate::ir::{IRNode, push_addr, push_bytes, push_inst, push_num};
use crate::lang::{cast_const_node_same_cluster, check_const_value_same_cluster};
use crate::rt::{
    AbstCall, Bytecode, CodeConf, CodeType, DecodedInst, decode_bytecode, is_burnable_jump,
    jump_dest_of, jump_disp_width, verify_bytecodes,
};
use crate::value::{ContractAddress, ValueTy};

// ---------------------------------------------------------------------------
// Relocation table — the wire format between the emitter (plan C9 task 2,
// later batch) and this core. THE STRUCT LAYOUT IS THE TASK-2 TABLE FORMAT:
// the emitter batch fills these from `vm/src/ir/compile.rs` region records and
// post-emission `decode_bytecode` jump decoding; changing a field here is a
// cross-batch change.
// ---------------------------------------------------------------------------

/// Which code container inside a [`ContractSto`] a [`FuncBurnEntry`] patches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuncCodeTarget {
    /// `ContractSto.userfuncs` entry carrying this 4-byte function signature
    /// (`rt::calc_func_sign` of the source name).
    UserFunc([u8; 4]),
    /// `ContractSto.abstcalls` entry carrying this abstract-hook id. The
    /// hook's code burns exactly like a user function (plan C9 task 2).
    Abst(AbstCall),
}

impl FuncCodeTarget {
    fn describe(&self) -> String {
        match self {
            FuncCodeTarget::UserFunc(sign) => format!("user function 0x{}", hex::encode(sign)),
            FuncCodeTarget::Abst(call) => format!("abstract hook {}", call.uint()),
        }
    }
}

/// One named-constant reference region: the byte range of one `push + cast
/// chain` inside the template function code (plan C9 task 2 region entry).
///
/// Geometry law (pinned by [`validate_func_entry`], enforced on every table):
/// - `start` is the inclusive offset of the chain's first (push) opcode byte;
///   `end` the exclusive offset one past the chain's last byte.
/// - Both boundaries must land on decoded instruction boundaries; regions are
///   pairwise disjoint, ascending by `start`, and in bounds.
/// - No jump instruction byte may fall inside a region; a jump target may not
///   fall strictly inside one (`start < target < end`) — a target exactly on
///   `start` stays put (lands on the NEW push), a target exactly on `end`
///   shifts with the region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurnRegion {
    /// The referenced constant's slot name. Several regions may share a name.
    pub name: String,
    /// Inclusive start offset in the template function code.
    pub start: u16,
    /// Exclusive end offset in the template function code.
    pub end: u16,
}

/// One jump displacement to fix up (plan C9 task 2 jump entry).
///
/// Coefficient law: `disp_off + 2` is the pc the template displacement is
/// relative to; `target = disp_off + 2 + disp` (template coordinates). A
/// region counts for this jump iff it lies fully between the slot and the
/// target, with the half-open rule "region end <= target, region end > slot
/// pc": coefficient `+1` on a forward jump (region between slot and target),
/// `-1` on a backward jump (region between target and slot), `0` otherwise. A
/// target exactly at a region START does not shift ("no change"); exactly at
/// a region END does ("change it"). [`validate_func_entry`] recomputes every
/// stored
/// coefficient from this law and refuses a mismatching table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurnJump {
    /// Template offset of the displacement's FIRST byte (opcode offset + 1;
    /// the i16 high byte for the relative-long family).
    pub disp_off: u16,
    /// Template displacement (the bytes currently in the code).
    pub disp: i16,
    /// Sign coefficient per region, parallel to the owning
    /// [`FuncBurnEntry::regions`] vector.
    pub coefs: Vec<i8>,
}

/// Per-function relocation entry. Only whitelist-passing, bytecode-encoded
/// functions carry entries; a function absent from the table is simply never
/// touched by a burn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncBurnEntry {
    pub target: FuncCodeTarget,
    pub regions: Vec<BurnRegion>,
    pub jumps: Vec<BurnJump>,
}

/// Address-table slot (plan C9 task 6: every `library [X]` / `inherit [X]`
/// item is a slot). The template resolves names to placeholder or inline
/// addresses at compile time; this entry keeps the name → position mapping a
/// burn needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrSlotInfo {
    pub name: String,
    pub table: AddrTableKind,
    /// Position inside the table's address list.
    pub index: u16,
    /// Source default when the source wrote an inline address
    /// (`library [X: <addr>]`); `None` when the item is name-only (no
    /// default — the binding chain must provide one or the build fails).
    pub default_addr: Option<Address>,
}

/// Which `ContractSto` address table a slot lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrTableKind {
    Library,
    Inherit,
}

impl AddrTableKind {
    fn name(self) -> &'static str {
        match self {
            AddrTableKind::Library => "library",
            AddrTableKind::Inherit => "inherit",
        }
    }
}

/// Per-constant slot metadata the frontend derives at template compile time
/// (plan C9 tasks 5/6 inputs + the task-2 reference-count reconciliation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstSlotInfo {
    pub name: String,
    /// `Some(ty)` when the constant carries a type annotation (`: T`); `None`
    /// when neither `: T` nor a literal suffix annotated it. A `None` here
    /// makes every binding to the constant non-burnable (plan C9 task 6).
    pub declared_ty: Option<ValueTy>,
    /// True when at least one function body references the constant.
    /// Never-referenced constants are not burnable (plan C9 task 6).
    pub referenced: bool,
    /// Front-end count of the constant's references in BURNABLE functions.
    /// Must equal the number of regions carrying this name across the table
    /// ([`validate_template`] enforces the reconciliation; plan C9 task 2).
    pub refs_in_burnable_fns: usize,
    /// True when at least one reference site sits in a function the emitter
    /// classified non-burnable (the site has no region entry). Any such
    /// reference makes the constant non-burnable (plan C9 task 6).
    pub has_ref_in_non_burnable_fn: bool,
    /// True when the constant is folded into another const's DEFINITION
    /// expression (`const B = A + 1` records A). A burn binding of A cannot
    /// reach B's compile-time fold, so the slot refuses and the wire falls
    /// back to a full recompile, which refolds B (fsr/c9d differential
    /// gate). Binding the DEPENDENT (B) stays burnable — its override
    /// replaces the whole definition face, so both roads agree byte for
    /// byte.
    pub has_definition_dependents: bool,
    /// True when a compile-time consumer bakes the value somewhere a burn
    /// cannot patch — today `rv64im function ... bytes = CONST` (the kernel
    /// container). The slot refuses bindings; the fallback recompile bakes
    /// the real value (D5 ruling, 2026-12-07).
    pub has_compile_time_face: bool,
}

/// The template artifact a burn starts from (plan C9 task 1: "take the
/// template artifact, the relocation table and the bindings, produce the
/// artifact"). Always the pristine template — never a
/// previously burned instance.
#[derive(Debug, Clone)]
pub struct BurnTemplate {
    /// The compiled contract storage; `sto.encode()` is the artifact bytes.
    pub sto: ContractSto,
    /// Relocation entries per patchable function.
    pub funcs: Vec<FuncBurnEntry>,
    /// Value-slot metadata.
    pub consts: Vec<ConstSlotInfo>,
    /// Address-slot metadata.
    pub addrs: Vec<AddrSlotInfo>,
    /// The post-burn capacity law every changed function must satisfy: the
    /// CONTAINER FORMAT ceiling (`CodeStuff.data` is a `BytesW2` — u16
    /// length prefix), NOT a chain cap (fsr/c9d review P7 ruling: chains
    /// and sidechains relax their caps at will, and judging the target cap
    /// is the contract author's job — the chain's own `SpaceCap` answers at
    /// its deploy/load admission).
    pub function_size: usize,
}

// ---------------------------------------------------------------------------
// C9 task 6 switch point
// ---------------------------------------------------------------------------

/// `address` / `bool` / `bytes` value slots are burnable since the plan C9
/// task 7 corpus certification (fsr/c9g lane, 2026-12-06): the shape-
/// invariant and differential gates passed for all three families on the
/// whole corpus plus the burn-certs fixture pack — every encoding band, both
/// flavors, all guard levels, zero failures (docs.loc/fsr/c9g.md, the
/// "switch ruling"). Before that certification the switch sat at `false`;
/// flipping it
/// back only reverts this constant (the gate code is unchanged).
pub const NON_SCALAR_FAMILY_GATE_OPEN: bool = true;

// ---------------------------------------------------------------------------
// Rejections
// ---------------------------------------------------------------------------

/// Why a burn was refused. Every refusal means "not burnable — fall back to a
/// full recompile" (plan C9 tasks 6/8); the wiring layer formats the message
/// into its warning/output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BurnRejectionKind {
    /// The binding targets a slot the burnability gate refused (plan C9 task 6).
    NotBurnableSlot,
    /// A plan C9 task 5 compatibility check failed.
    Compat,
    /// A fixed-up jump displacement left the `i16` range.
    JumpRange,
    /// Post-burn `verify_bytecodes` / capacity check failed (plan C9 task 3).
    Verify,
    /// The relocation table itself is malformed (emitter bug, bad template).
    TableInvalid,
    /// A binding names no slot of this template (plan C9 task 9: braces miss
    /// = hard error).
    UnknownSlot,
}

/// A refused burn: kind + human-readable detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurnRejection {
    pub kind: BurnRejectionKind,
    pub message: String,
}

impl BurnRejection {
    fn new(kind: BurnRejectionKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
    fn table(message: impl Into<String>) -> Self {
        Self::new(BurnRejectionKind::TableInvalid, message)
    }
    fn compat(message: impl Into<String>) -> Self {
        Self::new(BurnRejectionKind::Compat, message)
    }
}

impl std::fmt::Display for BurnRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

// ---------------------------------------------------------------------------
// Function burnability (plan C9 task 6, whitelist half of task 2)
// ---------------------------------------------------------------------------

/// Why a function refuses being patched. (`PartialEq`, not `Eq` — `Bytecode`
/// itself carries no `Eq`.)
#[derive(Debug, Clone, PartialEq)]
pub enum FunctionRefusal {
    /// The function is not `CodeType::Bytecode` (IR payload or RV64IM kernel).
    NotBytecodeCode,
    /// The code stream does not decode (corrupt or invalid opcode).
    Undecodable(String),
    /// Contains a jump form outside the burnable whitelist (absolute or
    /// short): mnemonic + its [`crate::rt::OpcodeClass`].
    ForbiddenJump(Bytecode),
    /// A jump target falls strictly inside a region.
    JumpTargetInsideRegion { target: usize, region: (u16, u16) },
    /// Free-form region geometry violation (bounds / overlap / instruction
    /// boundaries / jump-slot containment / displacement-slot sanity).
    BadRegionGeometry(String),
    /// A stored per-region coefficient disagrees with the coefficient law
    /// recomputed from the geometry.
    CoefMismatch {
        jump_index: usize,
        region_index: usize,
        stored: i8,
        expected: i8,
    },
    /// A jump target does not land on a decoded instruction boundary.
    TargetNotInstructionBoundary(usize),
}

/// Per-function burnability verdict (plan C9 task 6: exactly two classes —
/// `Patchable`/`NotTouched` are both "burnable"; a refusal carries the reason
/// for diagnostics only, the outcome is always the same "not burnable,
/// recompile").
#[derive(Debug, Clone, PartialEq)]
pub enum FunctionBurnStatus {
    /// Has regions, passes whitelist + geometry; burn patches it.
    Patchable,
    /// No regions recorded: burn never touches the function (nothing inside
    /// it can move, so its own jumps stay valid without fixups).
    NotTouched,
    /// Burn refuses; the reason is diagnostic.
    Refused(FunctionRefusal),
}

/// Classify one function: `codes` from the target's `code_stuff.data`,
/// `code_type` resolved from its `CodeConf`, `entry` the relocation record
/// (`None` = the emitter saw no regions in this function).
pub(crate) fn function_burn_status(
    codes: &[u8],
    code_type: CodeType,
    entry: Option<&FuncBurnEntry>,
) -> FunctionBurnStatus {
    let Some(entry) = entry else {
        return FunctionBurnStatus::NotTouched;
    };
    if entry.regions.is_empty() {
        // A well-formed table never records an entry without regions
        // (validate_template refuses one); defensively treat it as untouched.
        return FunctionBurnStatus::NotTouched;
    }
    // Code type gate: IR payloads and RV64IM kernels never burn.
    if code_type != CodeType::Bytecode {
        return FunctionBurnStatus::Refused(FunctionRefusal::NotBytecodeCode);
    }
    // Decode + whitelist.
    let insts = match decode_bytecode(codes) {
        Ok(v) => v,
        Err(e) => {
            return FunctionBurnStatus::Refused(FunctionRefusal::Undecodable(e.msg));
        }
    };
    for inst in &insts {
        if !is_burnable_jump(inst.op) && jump_disp_width(inst.op).is_some() {
            return FunctionBurnStatus::Refused(FunctionRefusal::ForbiddenJump(inst.op));
        }
    }
    match validate_func_entry(codes, &insts, entry) {
        Ok(()) => FunctionBurnStatus::Patchable,
        Err(EntryGeometryError::JumpTargetInsideRegion { target, region }) => {
            FunctionBurnStatus::Refused(FunctionRefusal::JumpTargetInsideRegion { target, region })
        }
        Err(EntryGeometryError::CoefMismatch {
            jump_index,
            region_index,
            stored,
            expected,
        }) => FunctionBurnStatus::Refused(FunctionRefusal::CoefMismatch {
            jump_index,
            region_index,
            stored,
            expected,
        }),
        Err(EntryGeometryError::TargetNotInstructionBoundary(target)) => {
            FunctionBurnStatus::Refused(FunctionRefusal::TargetNotInstructionBoundary(target))
        }
        Err(EntryGeometryError::BadGeometry(msg)) => {
            FunctionBurnStatus::Refused(FunctionRefusal::BadRegionGeometry(msg))
        }
    }
}

// ---------------------------------------------------------------------------
// Value-slot burnability (plan C9 task 6) — the binary slot gate
// ---------------------------------------------------------------------------

/// Why a value slot refuses bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotRefusal {
    /// Neither `: T` nor a literal suffix annotated the constant.
    NoTypeAnnotation,
    /// No function body ever referenced the constant.
    NeverReferenced,
    /// At least one reference sits in a non-burnable function.
    RefInNonBurnableFunction,
    /// The constant is folded into another const's definition expression —
    /// a binding cannot reach the dependent's compile-time fold (fsr/c9d).
    DefinitionDependent,
    /// A compile-time consumer bakes the value into a place a burn cannot
    /// patch (`rv64im function ... bytes = CONST`; D5 ruling).
    CompileTimeConsumer,
    /// `address` / `bool` / `bytes` and the shape/diff certification gate is
    /// still closed (plan C9 task 6; switch: [`NON_SCALAR_FAMILY_GATE_OPEN`]).
    FamilyGateClosed { ty: ValueTy },
}

/// The binary per-constant verdict (plan C9 task 6: only "burnable" and "not
/// burnable" exist; the refusal is diagnostic).
pub fn const_slot_burnability(slot: &ConstSlotInfo) -> Result<(), SlotRefusal> {
    const_slot_burnability_with_gate(slot, NON_SCALAR_FAMILY_GATE_OPEN)
}

/// [`const_slot_burnability`] with the family-gate position as a parameter.
/// Test-support seam for the plan C9 task 7 corpus gates (7.3 / 7.4): the
/// certification sweep exercised the `address` / `bool` / `bytes` families
/// through this seam while the shipped switch was still closed — that is how
/// the switch position got decided on real data instead of assumption. With
/// the switch now OPEN this seam is exactly [`const_slot_burnability`]
/// unless a caller passes `false` explicitly; it stays for re-certification
/// runs against a re-closed switch. Production code only ever calls
/// [`const_slot_burnability`].
pub(crate) fn const_slot_burnability_with_gate(
    slot: &ConstSlotInfo,
    non_scalar_family_gate_open: bool,
) -> Result<(), SlotRefusal> {
    let Some(ty) = slot.declared_ty else {
        return Err(SlotRefusal::NoTypeAnnotation);
    };
    if slot.has_compile_time_face {
        // D5: the value is baked into a construct the burn cannot patch
        // (rv64im kernel data). A recompile with the binding is the only
        // road that reaches it.
        return Err(SlotRefusal::CompileTimeConsumer);
    }
    if !slot.referenced {
        return Err(SlotRefusal::NeverReferenced);
    }
    if slot.has_ref_in_non_burnable_fn {
        return Err(SlotRefusal::RefInNonBurnableFunction);
    }
    if slot.has_definition_dependents {
        return Err(SlotRefusal::DefinitionDependent);
    }
    if !ty.is_uint() && !non_scalar_family_gate_open {
        // address / bool / bytes wait for the task-7 shape + differential
        // certification; uint families carry no such dependency.
        return Err(SlotRefusal::FamilyGateClosed { ty });
    }
    Ok(())
}

fn slot_refusal_text(reason: &SlotRefusal) -> String {
    match reason {
        SlotRefusal::NoTypeAnnotation => "no type annotation (: T or suffix)".to_string(),
        SlotRefusal::NeverReferenced => "never referenced by a function body".to_string(),
        SlotRefusal::RefInNonBurnableFunction => {
            "at least one reference sits in a non-burnable function".to_string()
        }
        SlotRefusal::DefinitionDependent => {
            "the constant folds into another const's definition — a binding cannot \
                 reach that fold; recompile with the binding instead"
                .to_string()
        }
        SlotRefusal::CompileTimeConsumer => {
            "a compile-time consumer bakes the value outside the patchable regions \
                 (rv64im kernel data) — recompile with the binding instead"
                .to_string()
        }
        SlotRefusal::FamilyGateClosed { ty } => format!(
            "type '{}' waits for the shape/differential certification gate",
            ty.name()
        ),
    }
}

// ---------------------------------------------------------------------------
// Compatibility checks (plan C9 task 5)
// ---------------------------------------------------------------------------

/// The `Value` a [`ConstOverride`] carries (the same-family / width law works
/// on values).
fn const_override_value(over: &ConstOverride) -> crate::value::Value {
    use crate::value::Value;
    match over {
        ConstOverride::Bool(b) => Value::Bool(*b),
        ConstOverride::Int(n) => Value::U128(*n),
        ConstOverride::Address(a) => Value::Address(*a),
        ConstOverride::Bytes(v) => Value::Bytes(v.clone()),
    }
}

/// Value-slot compatibility (plan C9 task 5): the new value must be in the
/// same cluster as the declared type and inside its width — the EXACT law a
/// full recompile's override rides (`apply_const_override` →
/// `cast_const_node_same_cluster`), so a burn refusal and the recompile's
/// directed error always agree.
///
/// fsr/c9d review D2 ruling (option c): `as T` cast-site range checks are
/// REMOVED. The compiler never second-guesses the author — a value that
/// truncates at some `as u8` site is the author's declared intent, and the
/// cast chain bytes stay untouched by a burn exactly as a recompile leaves
/// them (the truncated runtime semantics are identical on both roads, so the
/// differential law never depended on this gate). The former cast-face
/// inference (`cast_face_after`, a post-order emission-order coincidence)
/// went with the gate.
///
/// Immediate-bit slots (active when the compiler emits constant immediates)
/// are NOT modeled yet: the
/// compiler emits no constant-immediate operand slots today, so the table has
/// no such entry kind. When the compiler starts emitting them, add an
/// `ImmSlot` entry (name + immediate width) to the table and extend this
/// check with "new value fits the immediate width" (plan C9 task 5, third
/// bullet).
pub fn check_value_binding(
    slot: &ConstSlotInfo,
    value: &ConstOverride,
) -> Result<(), BurnRejection> {
    let Some(ty) = slot.declared_ty else {
        // Untyped slots never reach here through the burn entry (burnability
        // refuses them first); kept as a defensive compat failure.
        return Err(BurnRejection::compat(format!(
            "const '{}' has no declared type",
            slot.name
        )));
    };
    let value = const_override_value(value);
    // Same cluster + declared width — the exact law source literals and
    // overrides already obey (vm/src/lang/const_literal.rs).
    check_const_value_same_cluster(&value, ty)
        .map_err(|e| BurnRejection::compat(format!("const '{}': {}", slot.name, e.msg)))?;
    Ok(())
}

/// Address-slot compatibility (plan C9 task 5): the value must be a
/// contract-type address; table-level duplicate freedom is checked on the
/// FINAL tables in [`burn_contract`] / [`burn_lockscript`] (two bindings may
/// not collide either).
pub(crate) fn check_addr_binding(addr: &Address) -> Result<ContractAddress, BurnRejection> {
    ContractAddress::from_addr(*addr)
        .map_err(|e| BurnRejection::compat(format!("address slot: {}", e.msg)))
}

// ---------------------------------------------------------------------------
// New encodings (plan C9 task 3: encode each constant once)
// ---------------------------------------------------------------------------

/// THE one override-node construction (fsr/c9d review P10a): both the
/// template/recompile pass (`parse_top.rs::apply_const_override`) and the
/// burn's region re-encode ([`encode_const_region`]) build the node HERE, so
/// the differential law's "byte identity with a full recompile" holds by
/// construction instead of by two hand-kept copies staying in lockstep.
pub(super) fn const_override_to_node(over: &ConstOverride) -> Ret<Box<dyn IRNode>> {
    Ok(match over {
        ConstOverride::Bool(b) => push_inst(if *b {
            Bytecode::PTRUE
        } else {
            Bytecode::PFALSE
        }),
        ConstOverride::Int(n) => push_num(*n),
        ConstOverride::Address(a) => push_addr(*a),
        ConstOverride::Bytes(v) => push_bytes(v)?,
    })
}

/// The new region encoding for one constant value (plan C9 task 3): override
/// node → `cast_const_node_same_cluster` against the declared type → backend
/// emission. This is byte-for-byte the region a full recompile with the same
/// binding emits, because both paths funnel through the same functions.
pub fn encode_const_region(
    name: &str,
    over: &ConstOverride,
    declared_ty: ValueTy,
) -> Result<Vec<u8>, BurnRejection> {
    let node = const_override_to_node(over)
        .map_err(|e| BurnRejection::compat(format!("const '{name}': {}", e.msg)))?;
    let node = cast_const_node_same_cluster(node, declared_ty)
        .map_err(|e| BurnRejection::compat(format!("const '{name}': {}", e.msg)))?;
    let mut buf = Vec::new();
    node.codegen_into(&mut buf)
        .map_err(|e| BurnRejection::compat(format!("const '{name}': emit: {}", e.1)))?;
    Ok(buf)
}

/// Placeholder override for a typed constant without a source default (plan
/// C9 task 6: numeric 0, `false`, empty bytes, placeholder address). The
/// TEMPLATE compiler must build no-default constants from exactly this value
/// so template and burn agree on what sits in the code before a rewrite.
pub(crate) fn placeholder_const_override(ty: ValueTy) -> Option<ConstOverride> {
    match ty {
        ValueTy::U8 | ValueTy::U16 | ValueTy::U32 | ValueTy::U64 | ValueTy::U128 => {
            Some(ConstOverride::Int(0))
        }
        ValueTy::Bool => Some(ConstOverride::Bool(false)),
        ValueTy::Bytes => Some(ConstOverride::Bytes(Vec::new())),
        ValueTy::Address => {
            let mut raw = [0u8; Address::SIZE];
            raw[0] = Address::VERSION_CONTRACT;
            Some(ConstOverride::Address(Address::from(raw)))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Function patching (plan C9 task 3)
// ---------------------------------------------------------------------------

/// Apply one function's region replacements and jump fixups (plan C9 task 3).
///
/// `payloads` is parallel to `entry.regions`: the new encoding for each region
/// (unbound regions carry their original bytes). Every affected jump gets
/// `new_disp = template_disp + Σ coef × length_delta`; a result outside the
/// `i16` range refuses the burn ([`BurnRejectionKind::JumpRange`]). Equal-
/// length replacements fall out naturally: only the operand bytes change.
pub(crate) fn patch_function_code(
    codes: &[u8],
    entry: &FuncBurnEntry,
    payloads: &[Vec<u8>],
) -> Result<Vec<u8>, BurnRejection> {
    debug_assert_eq!(entry.regions.len(), payloads.len());
    // Length deltas per region (template → new).
    let mut deltas = Vec::with_capacity(entry.regions.len());
    for (region, payload) in entry.regions.iter().zip(payloads.iter()) {
        deltas.push(payload.len() as i64 - (region.end as i64 - region.start as i64));
    }

    // New displacements, then the shifted slot positions.
    let mut fixed_jumps = Vec::with_capacity(entry.jumps.len());
    for jump in &entry.jumps {
        let mut delta: i64 = 0;
        for (coef, d) in jump.coefs.iter().zip(deltas.iter()) {
            delta += *coef as i64 * *d;
        }
        let new_disp = jump.disp as i64 + delta;
        if new_disp < i16::MIN as i64 || new_disp > i16::MAX as i64 {
            return Err(BurnRejection::new(
                BurnRejectionKind::JumpRange,
                format!(
                    "jump at disp offset {} leaves i16 range: {} -> {}",
                    jump.disp_off, jump.disp, new_disp
                ),
            ));
        }
        // Regions entirely before the displacement slot shift the slot too.
        let slot_shift: i64 = entry
            .regions
            .iter()
            .zip(deltas.iter())
            .map(|(r, d)| if r.end <= jump.disp_off { *d } else { 0 })
            .sum();
        fixed_jumps.push((jump.disp_off as i64 + slot_shift, new_disp as i16));
    }

    // Splice: copy gaps, replace regions, track the running shift.
    let mut out = Vec::with_capacity(codes.len());
    let mut cursor = 0usize;
    for (region, payload) in entry.regions.iter().zip(payloads.iter()) {
        out.extend_from_slice(&codes[cursor..region.start as usize]);
        out.extend_from_slice(payload);
        cursor = region.end as usize;
    }
    out.extend_from_slice(&codes[cursor..]);

    // Write fixed displacements (2-byte BE — the whitelist admits only the
    // relative long family).
    for (slot, disp) in fixed_jumps {
        let slot = slot as usize;
        out[slot] = (disp >> 8) as u8;
        out[slot + 1] = (disp & 0xff) as u8;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Table validation (the anti-drift gate for the emitter batch)
// ---------------------------------------------------------------------------

/// Structured geometry violation of one relocation entry.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum EntryGeometryError {
    /// Free-form violation: bounds, ordering/overlap, instruction boundaries,
    /// jump-slot containment, displacement-slot sanity, code/table mismatch.
    BadGeometry(String),
    /// A jump target falls strictly inside a region.
    JumpTargetInsideRegion { target: usize, region: (u16, u16) },
    /// A stored coefficient disagrees with the recomputed law.
    CoefMismatch {
        jump_index: usize,
        region_index: usize,
        stored: i8,
        expected: i8,
    },
    /// A jump target does not land on a decoded instruction boundary.
    TargetNotInstructionBoundary(usize),
}

/// Validate one function's relocation entry against its decoded template code.
///
/// Enforces the geometry laws documented on [`BurnRegion`] / [`BurnJump`]
/// (plan C9 task 2), including recomputing every coefficient from geometry —
/// the strongest anti-drift gate for the emitter batch.
pub(crate) fn validate_func_entry(
    codes: &[u8],
    insts: &[DecodedInst],
    entry: &FuncBurnEntry,
) -> Result<(), EntryGeometryError> {
    let boundaries: std::collections::BTreeSet<usize> = insts.iter().map(|i| i.offset).collect();
    // Regions: bounds, ordering, disjointness, instruction boundaries.
    let mut prev_end = 0u16;
    for (idx, region) in entry.regions.iter().enumerate() {
        if region.end > codes.len() as u16 || region.start >= region.end {
            return Err(EntryGeometryError::BadGeometry(format!(
                "region #{idx} ('{}') out of bounds or empty: {}..{} (code len {})",
                region.name,
                region.start,
                region.end,
                codes.len()
            )));
        }
        if region.start < prev_end {
            return Err(EntryGeometryError::BadGeometry(format!(
                "region #{idx} ('{}') overlaps or precedes the previous region",
                region.name
            )));
        }
        if !boundaries.contains(&(region.start as usize))
            || !(boundaries.contains(&(region.end as usize)) || region.end as usize == codes.len())
        {
            return Err(EntryGeometryError::BadGeometry(format!(
                "region #{idx} ('{}') boundary not on an instruction boundary",
                region.name
            )));
        }
        prev_end = region.end;
    }
    // Jumps: slot geometry, containment, targets, coefficients.
    for (jidx, jump) in entry.jumps.iter().enumerate() {
        if jump.coefs.len() != entry.regions.len() {
            return Err(EntryGeometryError::BadGeometry(format!(
                "jump #{jidx}: coefficient count {} != region count {}",
                jump.coefs.len(),
                entry.regions.len()
            )));
        }
        if jump.disp_off < 1 || jump.disp_off as usize + 2 > codes.len() {
            return Err(EntryGeometryError::BadGeometry(format!(
                "jump #{jidx}: displacement slot {} outside the code",
                jump.disp_off
            )));
        }
        // The jump instruction's full byte span must stay outside every region.
        let jump_lo = jump.disp_off - 1; // opcode byte
        let jump_hi = jump.disp_off + 2; // relative-long family: opcode + i16
        for (ridx, region) in entry.regions.iter().enumerate() {
            if jump_lo < region.end && region.start < jump_hi {
                return Err(EntryGeometryError::BadGeometry(format!(
                    "jump #{jidx}: instruction bytes fall inside region #{ridx} ('{}')",
                    region.name
                )));
            }
        }
        // Target geometry from the template bytes themselves.
        let pc_after = jump.disp_off as i64 + 2;
        let target = pc_after + jump.disp as i64;
        if target < 0 || target > codes.len() as i64 {
            return Err(EntryGeometryError::BadGeometry(format!(
                "jump #{jidx}: target {target} outside the code"
            )));
        }
        // The specific inside-region rule outranks the generic
        // instruction-boundary rule (a target strictly inside a region is by
        // construction mid-stream data).
        for (ridx, region) in entry.regions.iter().enumerate() {
            if (region.start as i64) < target && target < region.end as i64 {
                return Err(EntryGeometryError::JumpTargetInsideRegion {
                    target: target as usize,
                    region: (region.start, region.end),
                });
            }
            // Recompute the coefficient law from the geometry.
            let b = region.end as i64;
            let expected = if b <= target && b > pc_after {
                1i8
            } else if b <= pc_after && b > target {
                -1i8
            } else {
                0i8
            };
            if jump.coefs[ridx] != expected {
                return Err(EntryGeometryError::CoefMismatch {
                    jump_index: jidx,
                    region_index: ridx,
                    stored: jump.coefs[ridx],
                    expected,
                });
            }
        }
        if !boundaries.contains(&(target as usize)) {
            return Err(EntryGeometryError::TargetNotInstructionBoundary(
                target as usize,
            ));
        }
        // Cross-check the stored template displacement against the bytes.
        let stored = i16::from_be_bytes([
            codes[jump.disp_off as usize],
            codes[jump.disp_off as usize + 1],
        ]);
        if stored != jump.disp {
            return Err(EntryGeometryError::BadGeometry(format!(
                "jump #{jidx}: table displacement {} != code bytes {stored}",
                jump.disp
            )));
        }
        // And against the decoder's own destination math.
        let Some(inst) = insts
            .iter()
            .find(|i| i.offset == (jump.disp_off - 1) as usize)
        else {
            return Err(EntryGeometryError::BadGeometry(format!(
                "jump #{jidx}: displacement slot {} is not a jump operand",
                jump.disp_off
            )));
        };
        let decoded_dest = jump_dest_of(inst.op, jump.disp_off as usize, &inst.imm);
        if decoded_dest != Some(target as usize) {
            return Err(EntryGeometryError::BadGeometry(format!(
                "jump #{jidx}: geometry target {target} disagrees with the decoder ({decoded_dest:?})"
            )));
        }
    }
    Ok(())
}

/// Look up a target's code bytes + code conf inside a [`ContractSto`].
pub fn resolve_func_codes<'a>(
    sto: &'a ContractSto,
    target: &FuncCodeTarget,
) -> Option<(&'a [u8], Option<CodeConf>)> {
    match target {
        FuncCodeTarget::UserFunc(sign) => {
            let func = sto
                .userfuncs
                .as_list()
                .iter()
                .find(|f| f.sign.as_array() == sign)?;
            let conf = CodeConf::parse(func.code_stuff.conf.uint()).ok();
            Some((func.code_stuff.data.as_slice(), conf))
        }
        FuncCodeTarget::Abst(call) => {
            let abst = sto
                .abstcalls
                .as_list()
                .iter()
                .find(|a| AbstCall::try_from_u8(a.sign[0]).ok().as_ref() == Some(call))?;
            let conf = CodeConf::parse(abst.code_stuff.conf.uint()).ok();
            Some((abst.code_stuff.data.as_slice(), conf))
        }
    }
}

/// Number of regions named `name` across the table.
pub(crate) fn region_count_for(funcs: &[FuncBurnEntry], name: &str) -> usize {
    funcs
        .iter()
        .flat_map(|f| f.regions.iter())
        .filter(|r| r.name == name)
        .count()
}

/// Full template validation (runs first in every contract burn).
///
/// Enforces: entry targets resolve in the sto and are bytecode functions
/// passing the whitelist; every recorded entry is
/// [`FunctionBurnStatus::Patchable`]; region names exist as referenced
/// consts; the reference-count reconciliation (plan C9 task 2: regions named
/// X == `refs_in_burnable_fns` of X); value/address slot namespaces do not
/// collide (plan C9 task 9); address slots resolve in bounds.
pub(crate) fn validate_template(template: &BurnTemplate) -> Result<(), BurnRejection> {
    for entry in &template.funcs {
        let Some((codes, conf)) = resolve_func_codes(&template.sto, &entry.target) else {
            return Err(BurnRejection::table(format!(
                "relocation entry target {} not found in the template contract",
                entry.target.describe()
            )));
        };
        let fail =
            |msg: String| BurnRejection::table(format!("{}: {msg}", entry.target.describe()));
        if entry.regions.is_empty() {
            return Err(fail(
                "relocation entry carries no regions (the table must not record it)".into(),
            ));
        }
        let conf =
            conf.ok_or_else(|| fail("relocation entry target has an invalid code conf".into()))?;
        let code_type = conf.code_type();
        if code_type != CodeType::Bytecode {
            return Err(fail(
                "relocation entry records a function that is not bytecode-encoded (IR/kernel)"
                    .into(),
            ));
        }
        let insts = decode_bytecode(codes)
            .map_err(|e| fail(format!("function code does not decode: {}", e.msg)))?;
        for inst in &insts {
            if !is_burnable_jump(inst.op) && jump_disp_width(inst.op).is_some() {
                return Err(fail(format!(
                    "contains the forbidden jump form {:?} (absolute or short displacement)",
                    inst.op
                )));
            }
        }
        validate_func_entry(codes, &insts, entry).map_err(|e| fail(format!("{e:?}")))?;
    }

    // Region names must be declared consts, referenced, and reconcile with
    // the front-end reference counts (plan C9 task 2 reconciliation).
    for entry in &template.funcs {
        for region in &entry.regions {
            let slot = template
                .consts
                .iter()
                .find(|c| c.name == region.name)
                .ok_or_else(|| {
                    BurnRejection::table(format!(
                        "region names const '{}' which has no slot entry",
                        region.name
                    ))
                })?;
            if !slot.referenced {
                return Err(BurnRejection::table(format!(
                    "region names const '{}' which is marked unreferenced",
                    region.name
                )));
            }
        }
    }
    for slot in &template.consts {
        let regions = region_count_for(&template.funcs, &slot.name);
        if regions != slot.refs_in_burnable_fns {
            return Err(BurnRejection::table(format!(
                "const '{}': {} table regions != {} counted references in burnable functions",
                slot.name, regions, slot.refs_in_burnable_fns
            )));
        }
    }

    // Slot namespaces stay disjoint (plan C9 task 9); address slots resolve
    // in bounds.
    for addr in &template.addrs {
        if template.consts.iter().any(|c| c.name == addr.name) {
            return Err(BurnRejection::table(format!(
                "slot name '{}' is declared both as a value slot and an address slot",
                addr.name
            )));
        }
        let len = match addr.table {
            AddrTableKind::Library => template.sto.library.length(),
            AddrTableKind::Inherit => template.sto.inherit.length(),
        };
        if addr.index as usize >= len {
            return Err(BurnRejection::table(format!(
                "address slot '{}' index {} outside its table (len {len})",
                addr.name, addr.index
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared binding gates (the contract and lockscript burn paths)
// ---------------------------------------------------------------------------

/// Refuse duplicate value bindings: a caller bug this core refuses loudly
/// (identical law on both burn paths).
fn reject_duplicate_value_bindings(
    value_bindings: &[(String, ConstOverride)],
) -> Result<(), BurnRejection> {
    for (name, _) in value_bindings {
        if value_bindings.iter().filter(|(n, _)| n == name).count() > 1 {
            return Err(BurnRejection::compat(format!(
                "duplicate binding for const '{name}'"
            )));
        }
    }
    Ok(())
}

/// Resolve + gate + encode the value bindings (plan C9 tasks 9 / 6 / 5 / 3,
/// in that order): each binding's name must exist among `slots`
/// ([`BurnRejectionKind::UnknownSlot`]), the slot must pass the per-slot
/// burnability gate (plan C9 task 6), the value must pass the
/// same-cluster / declared-width compat check (plan C9 task 5), and the
/// region encoding is built ONCE through [`encode_const_region`]. The
/// contract path passes [`NON_SCALAR_FAMILY_GATE_OPEN`], so the family gate
/// is the production one on both roads. Returns the name → new-bytes map
/// every unbound region falls back from.
fn resolve_value_encodings(
    slots: &[ConstSlotInfo],
    value_bindings: &[(String, ConstOverride)],
    family_gate_open: bool,
) -> Result<BTreeMap<String, Vec<u8>>, BurnRejection> {
    let mut encodings = BTreeMap::new();
    for (name, value) in value_bindings {
        let slot = slots.iter().find(|c| &c.name == name).ok_or_else(|| {
            BurnRejection::new(
                BurnRejectionKind::UnknownSlot,
                format!("binding names no value slot '{name}'"),
            )
        })?;
        const_slot_burnability_with_gate(slot, family_gate_open).map_err(|reason| {
            BurnRejection::new(
                BurnRejectionKind::NotBurnableSlot,
                format!(
                    "const '{name}' is not burnable: {}",
                    slot_refusal_text(&reason)
                ),
            )
        })?;
        check_value_binding(slot, value)?;
        let ty = slot
            .declared_ty
            .expect("burnability passed implies a declared type");
        encodings.insert(name.clone(), encode_const_region(name, value, ty)?);
    }
    Ok(encodings)
}

/// One function's burn payloads, parallel to `entry.regions`: a bound region
/// takes its new encoding, an unbound region keeps its template bytes cut
/// from `codes`. `None` = no region of this entry is being rewritten — the
/// function is left alone entirely.
fn region_payloads(
    codes: &[u8],
    entry: &FuncBurnEntry,
    encodings: &BTreeMap<String, Vec<u8>>,
) -> Option<Vec<Vec<u8>>> {
    let mut payloads = Vec::with_capacity(entry.regions.len());
    let mut any_bound = false;
    for region in &entry.regions {
        match encodings.get(region.name.as_str()) {
            Some(bytes) => {
                payloads.push(bytes.clone());
                any_bound = true;
            }
            None => payloads.push(codes[region.start as usize..region.end as usize].to_vec()),
        }
    }
    any_bound.then_some(payloads)
}

// ---------------------------------------------------------------------------
// Contract burn entry point (plan C9 tasks 1 / 3 / 5 / 6)
// ---------------------------------------------------------------------------

/// A completed burn.
#[derive(Debug, Clone, PartialEq)]
pub struct BurnReport {
    /// The burned contract storage. `sto.encode()` is the artifact bytes (the
    /// `CodeStuff.data` u16 length prefixes are part of that encoding).
    pub sto: ContractSto,
    /// Functions whose code changed (each re-verified post-burn).
    pub changed_functions: Vec<FuncCodeTarget>,
    /// Address slots rewritten (slot name, table, index).
    pub changed_addr_slots: Vec<(String, AddrTableKind, u16)>,
}

/// Burn value + address bindings into a pristine template (plan C9 task 1).
///
/// Order of gates — every refusal means "fall back to a full recompile"
/// except [`BurnRejectionKind::UnknownSlot`] and
/// [`BurnRejectionKind::TableInvalid`], which are hard errors (plan C9 task
/// 9: a brace naming no slot is a redeclaration-class error; a malformed
/// table is an emitter bug):
/// 1. `validate_template` — table geometry + reconciliation;
/// 2. binding resolution — names resolve to slots;
/// 3. burnability (plan C9 task 6) — per value slot, binary;
/// 4. compatibility (plan C9 task 5) — same cluster + declared width (the
///    recompile's own override law; `as T` cast-site ranges are NOT checked
///    — fsr/c9d review D2 ruling: the compiler never second-guesses the
///    author), contract-type addresses;
/// 5. patching (plan C9 task 3) — one encoding per constant, per-region
///    replacement, coefficient-fixed displacements, `i16` range law;
/// 6. post-burn verification — `verify_bytecodes` + `function_size` on every
///    changed function.
pub fn burn_contract(
    template: &BurnTemplate,
    value_bindings: &[(String, ConstOverride)],
    addr_bindings: &[(String, Address)],
) -> Result<BurnReport, BurnRejection> {
    burn_contract_with_family_gate(
        template,
        value_bindings,
        addr_bindings,
        NON_SCALAR_FAMILY_GATE_OPEN,
    )
}

/// [`burn_contract`] with the family-gate position as a parameter (test
/// support for the plan C9 task 7 corpus gates — see
/// [`const_slot_burnability_with_gate`]). Every other gate is the production
/// one; `family_gate_open == NON_SCALAR_FAMILY_GATE_OPEN` makes this exactly
/// [`burn_contract`].
pub fn burn_contract_with_family_gate(
    template: &BurnTemplate,
    value_bindings: &[(String, ConstOverride)],
    addr_bindings: &[(String, Address)],
    family_gate_open: bool,
) -> Result<BurnReport, BurnRejection> {
    validate_template(template)?;

    // Duplicates are a caller bug this core refuses loudly.
    reject_duplicate_value_bindings(value_bindings)?;
    for (name, _) in addr_bindings {
        if addr_bindings.iter().filter(|(n, _)| n == name).count() > 1 {
            return Err(BurnRejection::compat(format!(
                "duplicate binding for address slot '{name}'"
            )));
        }
    }

    // Resolve + gate value bindings.
    let encodings = resolve_value_encodings(&template.consts, value_bindings, family_gate_open)?;

    // Resolve + gate address bindings. A name may legally appear in BOTH
    // address tables (`library [X]` + `inherit [X]`): one binding names the
    // contract, so it rewrites every slot carrying the name — that is
    // exactly what a recompile's `addr_overrides` does (`parse_addr_list_kind`
    // applies the same override to each list). A `find`-only rewrite would
    // leave the other table on its template placeholder.
    let mut resolved_addrs: Vec<(&AddrSlotInfo, ContractAddress)> = Vec::new();
    for (name, addr) in addr_bindings {
        let checked = check_addr_binding(addr).map_err(|e| BurnRejection {
            kind: e.kind,
            message: format!("binding '{name}': {}", e.message),
        })?;
        let mut matched = false;
        for slot in template.addrs.iter().filter(|a| &a.name == name) {
            resolved_addrs.push((slot, checked));
            matched = true;
        }
        if !matched {
            return Err(BurnRejection::new(
                BurnRejectionKind::UnknownSlot,
                format!("binding names no address slot '{name}'"),
            ));
        }
    }

    // Patch functions.
    let mut sto = template.sto.clone();
    let mut changed_functions = Vec::new();
    for entry in &template.funcs {
        let codes = resolve_func_codes(&template.sto, &entry.target)
            .expect("validate_template resolved every target")
            .0;
        let Some(payloads) = region_payloads(codes, entry, &encodings) else {
            continue; // nothing inside this function is being rewritten
        };
        let patched = patch_function_code(codes, entry, &payloads)?;
        if patched != codes {
            write_function_code(&mut sto, &entry.target, patched)?;
            changed_functions.push(entry.target.clone());
        }
    }

    // Apply address slots; duplicate freedom checked on the FINAL tables
    // (plan C9 task 5: one address may not appear twice in one table).
    let mut changed_addr_slots = Vec::new();
    for (slot, addr) in &resolved_addrs {
        let list = match slot.table {
            AddrTableKind::Library => sto.library.as_mut(),
            AddrTableKind::Inherit => sto.inherit.as_mut(),
        };
        list[slot.index as usize] = *addr;
        changed_addr_slots.push((slot.name.clone(), slot.table, slot.index));
    }
    if !changed_addr_slots.is_empty() {
        check_addr_table_unique(&sto.library, AddrTableKind::Library)?;
        check_addr_table_unique(&sto.inherit, AddrTableKind::Inherit)?;
    }

    // Post-burn verification (plan C9 task 3): verify_bytecodes + capacity
    // on every changed function.
    for target in &changed_functions {
        let codes = resolve_func_codes(&sto, target).expect("just written").0;
        if codes.len() > template.function_size {
            return Err(BurnRejection::new(
                BurnRejectionKind::Verify,
                format!(
                    "burned {} code length {} exceeds the function size cap {}",
                    target.describe(),
                    codes.len(),
                    template.function_size
                ),
            ));
        }
        verify_bytecodes(codes).map_err(|e| {
            BurnRejection::new(
                BurnRejectionKind::Verify,
                format!("burned {} fails verification: {}", target.describe(), e.1),
            )
        })?;
    }

    Ok(BurnReport {
        sto,
        changed_functions,
        changed_addr_slots,
    })
}

fn check_addr_table_unique(
    list: &ContractAddrListW1,
    table: AddrTableKind,
) -> Result<(), BurnRejection> {
    let items = list.as_list();
    for i in 0..items.len() {
        for j in (i + 1)..items.len() {
            if items[i] == items[j] {
                return Err(BurnRejection::compat(format!(
                    "address {:?} appears twice in the {} table after burning",
                    items[i].to_addr().to_readable(),
                    table.name()
                )));
            }
        }
    }
    Ok(())
}

/// Write patched bytes back into the sto container (`CodeStuff.data` carries
/// the 16-bit length prefix — `BytesW2::from` re-derives it).
fn write_function_code(
    sto: &mut ContractSto,
    target: &FuncCodeTarget,
    codes: Vec<u8>,
) -> Result<(), BurnRejection> {
    let data = BytesW2::from(codes).map_err(|e| {
        BurnRejection::new(
            BurnRejectionKind::Verify,
            format!("code too long: {}", e.msg),
        )
    })?;
    match target {
        FuncCodeTarget::UserFunc(sign) => {
            let func = sto
                .userfuncs
                .as_mut()
                .iter_mut()
                .find(|f| f.sign.as_array() == sign)
                .expect("validate_template resolved every target");
            func.code_stuff.data = data;
        }
        FuncCodeTarget::Abst(call) => {
            let abst = sto
                .abstcalls
                .as_mut()
                .iter_mut()
                .find(|a| AbstCall::try_from_u8(a.sign[0]).ok().as_ref() == Some(call))
                .expect("validate_template resolved every target");
            abst.code_stuff.data = data;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Lockscript burn (plan C9 task 4)
// ---------------------------------------------------------------------------

/// Relocation entry for one lockscript leaf's lockbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockscriptLeafBurnEntry {
    /// Leaf index in source order (into `CompiledLockscript::leaves`).
    pub leaf_index: usize,
    /// Regions/jumps inside that leaf's lockbox.
    pub entry: FuncBurnEntry,
}

/// One per-leaf library slot (`Lockscript` leaves carry their own `libs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockscriptLibSlot {
    pub leaf_index: usize,
    /// Position inside the leaf's `libs` vector.
    pub lib_index: u16,
    pub name: String,
    /// Source default (inline address); `None` when name-only.
    pub default_addr: Option<Address>,
}

/// The plan for one lockscript burn: relocation entries + lib slots + value
/// slot metadata + the lockbox size law.
#[derive(Debug, Clone)]
pub struct LockscriptBurnPlan {
    pub leaves: Vec<LockscriptLeafBurnEntry>,
    pub lib_slots: Vec<LockscriptLibSlot>,
    pub consts: Vec<ConstSlotInfo>,
    /// Capacity law for patched lockboxes (`usize::MAX` = no cap).
    pub lockbox_size_cap: usize,
}

/// Burn a lockscript instance (plan C9 task 4): the same region replacement
/// runs inside each leaf's lockbox, lib slots rewrite the leaves' address
/// lists, then `finish_lockscript` rebuilds the source-order merkle tree —
/// new address and proofs fall out of the rebuild. Pure: the template is not
/// consumed, existing callers of `finish_lockscript` are untouched.
pub fn burn_lockscript(
    template: &CompiledLockscript,
    plan: &LockscriptBurnPlan,
    value_bindings: &[(String, ConstOverride)],
    addr_bindings: &[(String, Address)],
) -> Result<CompiledLockscript, BurnRejection> {
    // Validate every recorded leaf entry up front (mirrors
    // validate_template): lockbox must be bytecode, decode, pass the
    // whitelist and the geometry laws.
    for leaf_entry in &plan.leaves {
        let Some(leaf) = template.leaves.get(leaf_entry.leaf_index) else {
            return Err(BurnRejection::table(format!(
                "plan leaf index {} outside the lockscript leaves",
                leaf_entry.leaf_index
            )));
        };
        if leaf_entry.entry.regions.is_empty() {
            return Err(BurnRejection::table(format!(
                "leaf '{}': relocation entry carries no regions",
                leaf.name
            )));
        }
        let code_type = leaf.codeconf.code_type();
        let status = function_burn_status(&leaf.lockbox, code_type, Some(&leaf_entry.entry));
        match status {
            FunctionBurnStatus::Patchable => {}
            FunctionBurnStatus::NotTouched => {
                return Err(BurnRejection::table(format!(
                    "leaf '{}': relocation entry carries no regions",
                    leaf.name
                )));
            }
            FunctionBurnStatus::Refused(reason) => {
                return Err(BurnRejection::table(format!(
                    "leaf '{}' refuses burn: {reason:?}",
                    leaf.name
                )));
            }
        }
    }

    // Value-slot gates identical to the contract path.
    reject_duplicate_value_bindings(value_bindings)?;
    let encodings =
        resolve_value_encodings(&plan.consts, value_bindings, NON_SCALAR_FAMILY_GATE_OPEN)?;

    // Address slots: resolve against the per-leaf lib slots; the value and
    // address namespaces stay disjoint.
    for (name, _) in addr_bindings {
        if plan.lib_slots.iter().any(|s| &s.name == name)
            && plan.consts.iter().any(|c| &c.name == name)
        {
            return Err(BurnRejection::table(format!(
                "slot name '{name}' is declared both as a value slot and an address slot"
            )));
        }
        if addr_bindings.iter().filter(|(n, _)| n == name).count() > 1 {
            return Err(BurnRejection::compat(format!(
                "duplicate binding for address slot '{name}'"
            )));
        }
    }
    let mut resolved_libs: Vec<(usize, u16, ContractAddress)> = Vec::new();
    for (name, addr) in addr_bindings {
        let checked = check_addr_binding(addr).map_err(|e| BurnRejection {
            kind: e.kind,
            message: format!("binding '{name}': {}", e.message),
        })?;
        // C9 wire-C (plan task 11): every leaf's `libs` is the block's
        // library table — a name binding rewrites ALL its entries (a
        // `find`-only patch would leave the other leaves at their template
        // addresses and the rebuilt merkle would drift from a recompile).
        let slots: Vec<&LockscriptLibSlot> =
            plan.lib_slots.iter().filter(|s| &s.name == name).collect();
        if slots.is_empty() {
            return Err(BurnRejection::new(
                BurnRejectionKind::UnknownSlot,
                format!("binding names no address slot '{name}'"),
            ));
        }
        for slot in slots {
            resolved_libs.push((slot.leaf_index, slot.lib_index, checked));
        }
    }

    // Patch every leaf that carries a bound region; rewrite lib slots.
    let mut pending: Vec<PendingLockscriptLeaf> = Vec::with_capacity(template.leaves.len());
    for (leaf_idx, leaf) in template.leaves.iter().enumerate() {
        let mut lockbox = leaf.lockbox.clone();
        let mut libs = leaf.libs.clone();
        let entry = plan
            .leaves
            .iter()
            .find(|e| e.leaf_index == leaf_idx)
            .map(|e| &e.entry);
        if let Some(entry) = entry {
            if let Some(payloads) = region_payloads(&lockbox, entry, &encodings) {
                let patched = patch_function_code(&lockbox, entry, &payloads)?;
                if patched.len() > plan.lockbox_size_cap {
                    return Err(BurnRejection::new(
                        BurnRejectionKind::Verify,
                        format!(
                            "leaf '{}': burned lockbox length {} exceeds the cap {}",
                            leaf.name,
                            patched.len(),
                            plan.lockbox_size_cap
                        ),
                    ));
                }
                verify_bytecodes(&patched).map_err(|e| {
                    BurnRejection::new(
                        BurnRejectionKind::Verify,
                        format!(
                            "leaf '{}': burned lockbox fails verification: {}",
                            leaf.name, e.1
                        ),
                    )
                })?;
                lockbox = patched;
            }
        }
        for (leaf_idx_bind, lib_index, addr) in &resolved_libs {
            if *leaf_idx_bind == leaf_idx {
                let idx = *lib_index as usize;
                if idx >= libs.len() {
                    return Err(BurnRejection::table(format!(
                        "leaf '{}': lib slot index {idx} outside its lib list (len {})",
                        leaf.name,
                        libs.len()
                    )));
                }
                libs[idx] = addr.to_addr();
            }
        }
        pending.push(PendingLockscriptLeaf {
            name: leaf.name.clone(),
            lockbox,
            codeconf: leaf.codeconf,
            libs,
        });
    }

    // Per-leaf lib list duplicate freedom (plan C9 task 5, per address list).
    for leaf in &pending {
        for i in 0..leaf.libs.len() {
            for j in (i + 1)..leaf.libs.len() {
                if leaf.libs[i] == leaf.libs[j] {
                    return Err(BurnRejection::compat(format!(
                        "leaf '{}': address {:?} appears twice in its lib list after burning",
                        leaf.name,
                        leaf.libs[i].to_readable()
                    )));
                }
            }
        }
    }

    finish_lockscript(template.name.clone(), pending).map_err(|e| {
        BurnRejection::new(
            BurnRejectionKind::Verify,
            format!("lockscript merkle rebuild failed: {}", e.msg),
        )
    })
}
