use dyn_clone::clone_box;
use field::Address as FieldAddress;
use std::collections::{HashMap, HashSet};
use std::convert::TryInto;
use sys::*;

use crate::ir::*;
use crate::rt::*;
use crate::value::*;
use crate::*;

mod act_width_lint;
mod call;
mod container;
mod context;
mod cursor;
mod expr;
pub(crate) mod splice;
mod stmt;

use cursor::Cursor;

#[derive(Clone)]
enum SymbolEntryV2 {
    Slot(u8),
    Bind(Box<dyn IRNode>),
    Const(Box<dyn IRNode>),
    /// WP-C (TESTRT §3.2.3): a unit-scope function — a plain `function` of
    /// the compilation unit or a `function inline` helper. Calling the bare
    /// name splices its body into this one (compile-time inlining); using it
    /// in a value position is a type-position error (a function has no
    /// value). The index addresses `Syntax::unit_fns`.
    UnitFn(usize),
}

/// WP-C (TESTRT §3.2.5/§3.2.6): one spliceable function of a compilation
/// unit — its declaration shape plus the raw body tokens (with their span
/// sidecar, so spliced code reports the callee's own source lines).
///
/// A unit is whatever the *driver* says it is (§3.2.6): the contract backend
/// feeds every function of one `contract` block, the test backend (WP-H)
/// feeds a test root plus the inline helpers, a main-call template unit feeds
/// the referenced main-call functions. The compiler has a single resolution
/// order (§3.2.3) and no kind-specific branch — it only ever sees this list.
///
/// `function external` / `function rv64im` / bodyless declarations never
/// become `SpliceFn`s (they have no spliceable FitSH statement body here).
#[derive(Debug, Clone)]
pub struct SpliceFn {
    /// Declared function name (unit-scope namespace).
    pub name: String,
    /// `(name, declared type?)`. Inline declarations require typed params;
    /// plain unit functions may omit types (the splice binds one argument
    /// per declared name either way).
    pub params: Vec<(String, Option<ValueTy>)>,
    /// Declared return type (`-> T`), if any.
    pub ret_ty: Option<ValueTy>,
    /// Struct shape in the declared return type position (M2-core sideband:
    /// the wire `ret_ty` stays `Bytes` for the value form / `Compo` for the
    /// reference form; the nominal identity + form ride here).
    pub ret_struct: Option<crate::ir::StructRefShape>,
    /// Struct shape per declared parameter, parallel to `params` (M2-core
    /// sideband; splice binding pins the param slot's L1 type from it).
    pub param_structs: Vec<Option<crate::ir::StructRefShape>>,
    /// Flat container shape in the declared return type position (`-> list<T>`
    /// / `-> map<K, V>`, M3-container sideband; wire `ret_ty` stays `Compo`).
    pub ret_container: Option<crate::ir::ContainerTypeShape>,
    /// Flat container shape per declared parameter, parallel to `params`
    /// (M3-container sideband; splice binding enforces exact container match
    /// and sets the parameter slot's L1 type).
    pub param_containers: Vec<Option<crate::ir::ContainerTypeShape>>,
    /// True for `function inline` — never independently compiled, never
    /// enters the function table. Informational for the splicer (both kinds
    /// splice identically); drivers use it to build test/main-call units.
    pub is_inline: bool,
    /// Body tokens inside the declaration's `{ .. }` (unexpanded, original
    /// spelling — macros inside a spliced body are not supported).
    pub tokens: Vec<Token>,
    /// Parallel span sidecar of `tokens` (the callee's own lines: splice
    /// errors and source-map entries report these).
    pub spans: Vec<TokenSpan>,
    /// Source file the body came from (error prefixes).
    pub file: Option<String>,
}

#[derive(Clone, Copy)]
struct SlotStateV2 {
    mutable: bool,
}

/// WP-R7 (REFACTOR-LIST §7): one block scope of the slot allocator. Entered
/// with every `{}` group block / while body / if branch / splice body; the
/// `local_alloc` watermark captured here is restored on exit so sibling
/// blocks reuse the same slot segment (Lua freereg). `bound` lists the slot
/// bindings made while this scope was innermost — they die with the block.
struct ScopeMark {
    local_alloc: u8,
    bound: Vec<(String, u8)>,
}

/// DEF-h11-1 (hard-b5): the recursive-descent parser has no stack budget of
/// its own — a deeply nested source died with SIGABRT (stack overflow, an
/// uncatchable abort, not a panic) around 540 nested `(` levels in the debug
/// build, while 512 compile green (measured bisection: 520 ok / 540 abort;
/// h11 lane log). Every syntactic nesting level — parenthesized groups,
/// index chains, value containers, nested statement blocks, chained
/// assignments — funnels through `parse_item`, so that call is the one
/// place to count the budget: past `MAX_PARSE_DEPTH` the parser answers a
/// located, directed error instead of crashing. The cap sits just above the
/// empirically green leg (512, pinned by the ft limits suite) and below the
/// measured crash threshold, so nothing it rejects would have compiled
/// anyway; realistic sources nest well under 100 levels.
pub(super) const MAX_PARSE_DEPTH: usize = 520;

#[derive(Default)]
struct ParserModeV2 {
    expect_retval: bool,
    loop_depth: usize,
    // While parsing the true branch of `cond ? yes : no`, `identifier :`
    // is the ternary colon — not a `Lib:foo` view call.
    ternary_true_branch: bool,
    // WP-C: while a spliced function body is being parsed, `return`/`end`
    // inside any nested block is rejected (they are frame terminators and a
    // splice has no frame of its own); the splicer's top-level loop handles
    // the tail `return`/`end` itself, before parse_item sees them.
    in_splice: bool,
    // DEF-h11-1: current recursive-descent nesting depth, incremented per
    // `parse_item` entry and restored on exit (see `MAX_PARSE_DEPTH`).
    parse_depth: usize,
}

#[derive(Default)]
struct ParserEmitV2 {
    irnode: IRNodeArray,
    source_map: SourceMap,
    /// Body-level diagnostics that do not abort compilation (T4: calling a
    /// `()` function with arguments). Collected during `parse` and returned
    /// by `parse_with_warnings`.
    warnings: Vec<String>,
}

#[derive(Default)]
struct ParserInjectedV2 {
    ext_params: Option<Vec<(String, ValueTy)>>,
    ext_libs: Option<Vec<(String, u8, Option<FieldAddress>)>>,
    ext_consts: Option<Vec<(String, Box<dyn IRNode>)>>,
    skip_empty_param_prelude: bool,
    /// T3: cross-contract call-check table — this contract's own functions
    /// (rv64im included), direct parents and direct libraries with loaded
    /// `<Name>.fitsh` headers. Disabled (`enabled == false`) on every
    /// non-contract path, so those callers parse exactly as before.
    header_checks: HeaderCallTable,
}

/// The struct environment a body compiles with (plan §8.6 items 2/3): the
/// scope's visible schemas plus the current declaration's struct shapes.
/// Guard level (CHANGES C4, three-round ladder 2026-12-04: levels are trust
/// knobs, plan §2.4). This enum plus its dispatch methods below are the
/// SINGLE emission decision table for every guard bit — the bit × level
/// registration matrix is rendered here in code; a new guard bit MUST enter
/// this table (as a method/row below) before any emitter may consume it.
///
/// Registration matrix (CHANGES C4 three-round table, authoritative — plan
/// §2.4):
///
/// ```text
/// guard bit                                   | L0 | L1 | L2 (default) | L3
/// --------------------------------------------|----|----|--------------|---
/// A  `as Struct` decode (user syntax)         | retype only        | skeleton | full §8.4 | full §8.4
/// B1 len8 `CU8` frame (layout machinery)      | ✓  | ✓  | ✓  | ✓      (always — never level-gated)
/// B2 `SIZE`<=255 assembly assert              | –  | –  | ✓  | ✓
/// C① external entry decode                    | –  | –  | ✓ unconditional | ✓
/// C② external exit decode                     | –  | –  | ✓ unconditional | ✓
/// C③④ external container walk, entry + exit   | –  | –  | ✓  | ✓
/// C⑤ bool normalization, external             | –  | –  | ✓  | ✓
/// C⑦ instance-internal boundary guards        | –  | –  | –  | ✓ unconditional (insurance)
/// ```
///
/// Compile-time checks (exact match / pinned / container exact / schema
/// static rejection) stay armed at every level and emit zero bytes.
/// Spliced (unit-function) bodies are boundary-less at every level (splice
/// golden law). Levels are policy, not security: the flag only shifts failure
/// timing and gas, it never enters the header or the chain (plan §2.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuardLevel {
    /// L0 pure compile-time tier: trust yourself. Zero runtime guard bytes —
    /// `as Struct` decode retypes the sideband only (0 instructions), B2
    /// assembly asserts off. Scalar `as` casts and the len8 `CU8` frame
    /// (B1) still emit (semantic conversion / layout machinery, not guards).
    L0,
    /// L1 structure-skeleton tier: guard against low-level accidents, trust
    /// no boundary. `as Struct` gets the skeleton only (TIS prefix for
    /// non-known sources + fixed `SIZE == W` / varlen frame walk + strict
    /// total consumption + total <= 255) — NO field-level semantic checks
    /// (address eager CTO, bool normalization off; address validates at the
    /// field-read cast, bool reads as non-zero-is-true). No call boundary is
    /// guarded (external included).
    L1,
    /// L2 boundary-hardening tier — THE COMPILER DEFAULT (three-2). External
    /// boundary guarded unconditionally both ways (entry/exit decode full
    /// §8.4, container walks entry+exit, bool normalization) + full-strength
    /// `as Struct` + B2 assembly asserts. Instance-internal call paths stay
    /// unguarded (contract state isolation, ruling II-1/2).
    #[default]
    L2,
    /// L3 full-insurance tier: every position unconditionally guarded = L2 +
    /// instance-internal call boundary guards (entry/exit/container walks on
    /// framed contract entries and abstract hooks, same shape as external).
    /// An opt-in insurance/debug tier — early loud failure, gas paid by the
    /// buyer (MIN policy-bit exemption: the tier exists precisely to add
    /// these bytes).
    L3,
}

/// A-family (user-syntax `as Struct` decode) strength ladder — the `A` row
/// of the registration table above.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsDecodeStrength {
    /// L0: the decode emits ZERO instructions — the target type attaches to
    /// the sideband only (field-layout lowering still depends on it). Pure
    /// user self-reliance.
    Retype,
    /// L1: source-type prefix (`TIS Bytes`) for non-known sources + the
    /// structural skeleton (fixed `SIZE == W`; varlen frame walk + strict
    /// total consumption + total <= 255). No field-level semantics.
    Skeleton,
    /// L2+: full §8.4 sequence (skeleton + address eager CTO + bool
    /// normalization). Constant within the L2+ domain (ruling III-5: the
    /// explicit-guard cross-level stability promise holds from L2 up).
    Full,
}

impl GuardLevel {
    /// Parse the CLI/manifest spelling: `0`..`3` or `l0`..`l3` (case
    /// insensitive).
    pub fn parse(s: &str) -> Option<GuardLevel> {
        let t = s.trim().to_ascii_lowercase();
        match t.as_str() {
            "0" | "l0" => Some(GuardLevel::L0),
            "1" | "l1" => Some(GuardLevel::L1),
            "2" | "l2" => Some(GuardLevel::L2),
            "3" | "l3" => Some(GuardLevel::L3),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            GuardLevel::L0 => "L0",
            GuardLevel::L1 => "L1",
            GuardLevel::L2 => "L2",
            GuardLevel::L3 => "L3",
        }
    }

    /// Registration row A: the `as Struct` decode strength this level buys.
    pub fn as_decode(&self) -> AsDecodeStrength {
        match self {
            GuardLevel::L0 => AsDecodeStrength::Retype,
            GuardLevel::L1 => AsDecodeStrength::Skeleton,
            GuardLevel::L2 | GuardLevel::L3 => AsDecodeStrength::Full,
        }
    }

    /// Registration row B2: the `SIZE`<=255 assembly-protocol assert.
    /// (Ruling recorded 2026-12-04: the three-round registration table
    /// governs — L2+ insert, L0/L1 skip — superseding the one-round D3-a
    /// "always, not level-gated" wording for B2. The len8 `CU8` frame (B1)
    /// stays always-inserted at every level: layout machinery.)
    pub fn b2_assembly(&self) -> bool {
        matches!(self, GuardLevel::L2 | GuardLevel::L3)
    }

    /// Registration rows C①/C③④/C⑤ entry side: whether a contract-table
    /// declaration arms its framed entry boundary (entry decode guards +
    /// entry container walks). `external` = the declaration is `function
    /// external`. L2 arms the external boundary only (state isolation:
    /// instance-internal paths are zero-guard, ruling II-2); L3 arms the
    /// whole framed table (insurance, C⑦); L0/L1 arm nothing.
    pub fn framed_entry_arming(&self, external: bool) -> bool {
        match self {
            GuardLevel::L0 | GuardLevel::L1 => false,
            GuardLevel::L2 => external,
            GuardLevel::L3 => true,
        }
    }

    /// Registration rows C②/C③④/C⑤ exit side + C⑦: whether THIS body
    /// arms its exit boundary (exit decode guards + exit container walks).
    /// Same arming the entry side got (framed boundary ⇔ guarded boundary):
    /// L2 external-only, L3 whole framed table, L0/L1 none.
    pub fn exit_guard_arming(&self, framed: bool) -> bool {
        match self {
            GuardLevel::L0 | GuardLevel::L1 => false,
            GuardLevel::L2 | GuardLevel::L3 => framed,
        }
    }
}

/// `Default` (= no structs) is byte-identical to the pre-struct compiler on
/// every path that does not thread one.
#[derive(Clone, Default)]
pub struct StructEnv {
    /// Visible schemas: the scope's block-level table overlaid on the
    /// file-level table (D-S20; names are disjoint by the no-shadow law).
    pub schemas: HashMap<String, std::rc::Rc<crate::ir::StructSchema>>,
    /// L1 type per declared parameter, parallel to `args` (M2 L1 sideband:
    /// a struct parameter carries its schema; scalars carry their width).
    /// Empty = all parameters `Unknown`.
    pub param_l1: Vec<crate::ir::L1Ty>,
    /// The declared return struct (`-> Point` or `-> ref Point`), if any —
    /// exit guards and L1 typing of the tail value.
    pub ret_l1: Option<crate::ir::L1Ty>,
    /// True on framed contract-table entries (`function external`, plain
    /// contract functions, abstract hooks): struct-typed parameters get the
    /// entry decode guard when the guard level arms this boundary (plan
    /// §8.5/§2.4). The per-level arming decision is made ONCE at the
    /// declaration parser (`GuardLevel::framed_entry_arming`): L2 arms
    /// `external` entries only (instance-internal paths are state-isolated,
    /// zero guard), L3 arms the whole framed table (insurance tier), L0/L1
    /// arm nothing. Unit-projection paths (test roots, main-call templates)
    /// stay false.
    pub framed_entry: bool,
    /// CHANGES C4: this declaration is `function external` (the contract
    /// boundary — the one unconditional guard edge at L2+, ruling II-1).
    /// Carries the boundary identity to the exit-guard dispatcher
    /// (`apply_fn_exit_guard`); entry-side arming is already folded into
    /// `framed_entry`.
    pub external: bool,
    /// CHANGES C4: the build's guard level (plan §2.4 — levels are policy).
    /// Threaded once per build (CLI `--guard-level` / default L2) and read
    /// at every guard emission site through the registration-table dispatch
    /// methods on [`GuardLevel`].
    pub guard_level: GuardLevel,
}

impl StructEnv {
    pub fn schema(&self, name: &str) -> Option<std::rc::Rc<crate::ir::StructSchema>> {
        self.schemas.get(name).cloned()
    }
}

pub struct Syntax {
    cursor: Cursor,
    /// P2-D03 T1: source-file name for `{file}:{line}:{col}` prefixes.
    source_file: Option<String>,
    symbols: HashMap<String, SymbolEntryV2>,
    slots: HashMap<u8, SlotStateV2>,
    slot_used: HashSet<u8>,
    libs: HashMap<String, (u8, Option<FieldAddress>)>,
    /// WP-R7: allocation cursor — the next auto-assigned local slot index.
    /// Rolled back to the enclosing scope's watermark on block exit.
    local_alloc: u8,
    /// WP-R7: monotonic frame size — the highest `local_alloc` ever reached.
    /// `finalize_alloc` emits `ALLOC local_max`, so every slot index baked
    /// into the emitted bytes stays inside the frame's locals capacity even
    /// after the cursor rolled back (dead block bytes still execute).
    local_max: u8,
    /// WP-R7: the open block scopes (innermost last). Empty at body top
    /// level — bindings made there never roll back.
    scopes: Vec<ScopeMark>,
    mode: ParserModeV2,
    emit: ParserEmitV2,
    injected: ParserInjectedV2,
    /// WP-C (§3.2.6): the unit's spliceable functions, injected by the
    /// driver. Bare-name calls resolving here are spliced (§3.2.5).
    unit_fns: Vec<SpliceFn>,
    /// WP-C: the unit-scope symbol view — injected consts plus the unit
    /// function names. A spliced body resolves free names against this view
    /// only, so caller locals can never leak into a callee body (hygiene).
    unit_scope: HashMap<String, SymbolEntryV2>,
    /// WP-C: the chain of functions currently being spliced (recursion /
    /// mutual-recursion cycle detection — splice termination).
    splicing: Vec<String>,
    /// WP-C: monotonic counter for hygienic rename suffixes.
    hygiene: usize,
    /// WP-R6 (REFACTOR-LIST §6): the splice exit context of the spliced
    /// block currently being parsed (pushed by `splice_unit_fn`); a
    /// statement-position `return` anywhere in the body attaches to it and
    /// degrades to an early return through its patch list.
    splice_ctx: Option<std::rc::Rc<std::cell::RefCell<crate::ir::SpliceExitCtx>>>,
    /// WP5 (C-2): opt-in source-line receipts for contract `assert`/`abort`.
    /// When false (the default) the statement branches emit exactly the
    /// pre-WP5 `AST`/`ABT` bytecode — compilation output is byte-identical.
    /// When true they emit `REQ <line>, <cond>` (`abort` = `REQ <line>,
    /// false`), so the failure receipt reads `require failed: <source line>`.
    /// Threaded from the fitshc compile options (`--assert-lines` /
    /// `[test] assert_lines`); never set by the build path.
    assert_lines: bool,
    /// Size switch: rewrite `require <code>, cond` to `assert cond` in the
    /// compiled artifact (drops the error-code immediate). Default off.
    /// CLI `--require-as-assert` > fitsh.toml `[build] require_as_assert`.
    require_as_assert: bool,
    /// M2-core struct environment: visible schemas + this declaration's
    /// param/return struct shapes (plan §8.6). Empty keeps pre-struct bytes.
    structs: StructEnv,
    /// M2-core L1 sideband: slot index → currently known type of the value
    /// held in that slot (plan §2.1/§8.6 item 3). Unannotated locals update
    /// on re-assignment; block rollback drops entries with the slot itself.
    slot_tys: HashMap<u8, crate::ir::L1Ty>,
    /// M3-pin L2 sideband: slot index → explicitly annotated (`var/let x: T`)
    /// pinned contract type (plan §3.2/D1/D3). Pure compile-time constraint
    /// (zero emitted bytes); block rollback drops entries with the slot.
    slot_pinned: HashMap<u8, crate::ir::L1Ty>,
    /// M3-container: declared container return type (`-> list<T>` / `-> map<K, V>`)
    /// of the currently-spliced inline/unit function, used to check spliced
    /// `return` expressions with exact matching (zero bytes).
    splice_ret_container: Option<crate::ir::L1Ty>,
    /// While an `if`/`while` CONDITION is being parsed, a following `{` is
    /// the block opener — never a `Name { .. }` composite literal (the
    /// parser-side twin of the debug_flavor ExprCtx arbitration; `if x {`
    /// keeps the block reading).
    cond_block_ctx: bool,
    /// C2/G7 follow-up: the statement just parsed by the enclosing sequence
    /// was a raw `bytecode { .. }` block. A raw body carries the author's own
    /// exit opcodes, so a declared-return function may end on it without
    /// tripping the implicit-`end` fall-through check. Only read by the G7
    /// arm; codegen is untouched (the synthesized `end` is still appended,
    /// keeping emitted bytes identical to the pre-fix compiler).
    last_stmt_raw_bytecode: bool,
}

impl Default for Syntax {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl Syntax {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self {
            cursor: Cursor::new(tokens),
            emit: ParserEmitV2 {
                irnode: IRNodeArray::with_opcode(Bytecode::IRBLOCK),
                ..Default::default()
            },
            ..Self::empty()
        }
    }

    /// P2-D03 T1: source-file name for error prefixes (purely presentational).
    pub fn with_source_file(mut self, file: Option<String>) -> Self {
        self.source_file = file;
        self
    }

    /// P2-D03 T1: like [`Syntax::new`] with the tokenizer's parallel span
    /// table for position-prefixed error messages. Token behavior identical.
    pub fn new_with_spans(tokens: Vec<Token>, spans: Vec<TokenSpan>) -> Self {
        Self {
            cursor: Cursor::with_spans(tokens, spans),
            emit: ParserEmitV2 {
                irnode: IRNodeArray::with_opcode(Bytecode::IRBLOCK),
                ..Default::default()
            },
            ..Self::empty()
        }
    }

    /// P2-D03 T1: spans + source file in one constructor.
    pub fn new_with_spans_at(
        tokens: Vec<Token>,
        spans: Vec<TokenSpan>,
        file: Option<String>,
    ) -> Self {
        Self::new_with_spans(tokens, spans).with_source_file(file)
    }

    /// `{file}:{line}:{col}: ` prefix at the cursor (empty on the spanless
    /// path). `file` is threaded from the fitshc contract layer when known.
    pub(super) fn pos_here(&self) -> String {
        let at = self.cursor.pos_prefix();
        match &self.source_file {
            Some(file) if !at.is_empty() => format!("{file}:{at}"),
            _ => at,
        }
    }

    /// Position-prefixed fault anchored at the cursor (`errf_at!` helper).
    pub(super) fn err_here(&self, msg: impl std::fmt::Display) -> Error {
        Error::fault(format!("{}{}", self.pos_here(), msg))
    }

    fn empty() -> Self {
        Self {
            cursor: Cursor::new(Vec::new()),
            source_file: None,
            symbols: HashMap::new(),
            slots: HashMap::new(),
            slot_used: HashSet::new(),
            libs: HashMap::new(),
            local_alloc: 0,
            local_max: 0,
            scopes: Vec::new(),
            mode: ParserModeV2::default(),
            emit: ParserEmitV2::default(),
            injected: ParserInjectedV2::default(),
            unit_fns: Vec::new(),
            unit_scope: HashMap::new(),
            splicing: Vec::new(),
            hygiene: 0,
            splice_ctx: None,
            assert_lines: false,
            require_as_assert: false,
            structs: StructEnv::default(),
            slot_tys: HashMap::new(),
            slot_pinned: HashMap::new(),
            splice_ret_container: None,
            cond_block_ctx: false,
            last_stmt_raw_bytecode: false,
        }
    }

    pub fn with_params(
        mut self,
        params: Vec<(String, ValueTy)>,
        skip_empty_param_prelude: bool,
    ) -> Self {
        self.injected.ext_params = Some(params);
        self.injected.skip_empty_param_prelude = skip_empty_param_prelude;
        self
    }

    pub fn with_libs(mut self, libs: Vec<(String, u8, Option<FieldAddress>)>) -> Self {
        self.injected.ext_libs = Some(libs);
        self
    }

    /// T3: the cross-contract call-check table (own functions incl. rv64im,
    /// direct parents, direct libraries with headers). Only injected on the
    /// contract compilation path.
    pub fn with_header_checks(mut self, table: HeaderCallTable) -> Self {
        self.injected.header_checks = table;
        self
    }

    /// The library name bound at index `idx`, if any (T3: Ext/Use call
    /// targets carry the index; the check table is keyed by name).
    pub(super) fn lib_name_of_idx(&self, idx: u8) -> Option<&str> {
        self.libs
            .iter()
            .find(|(_, (bound, _))| *bound == idx)
            .map(|(name, _)| name.as_str())
    }

    pub fn with_consts(mut self, consts: Vec<(String, Box<dyn IRNode>)>) -> Self {
        self.injected.ext_consts = Some(consts);
        self
    }

    /// WP-C (§3.2.6, unit-composition driver interface): inject the unit's
    /// spliceable functions. Every name registers in the unit scope (same
    /// namespace as the injected consts — a collision is a redeclaration
    /// error), and a bare-name call to any of them splices the body here
    /// (§3.2.5). The empty default (every pre-WP-C caller) keeps the exact
    /// pre-WP-C behavior: no name registers, bare calls resolve as before.
    pub fn with_unit_fns(mut self, fns: Vec<SpliceFn>) -> Self {
        self.unit_fns = fns;
        self
    }

    /// WP5 (C-2): opt-in `assert`/`abort` source-line receipts. `false`
    /// (the default) keeps the `AST`/`ABT` bytecode byte-identical; `true`
    /// emits `REQ <line>, <cond>` from the statement parser. Only the fitshc
    /// test path arms it (`--assert-lines` / `[test] assert_lines`); call
    /// bodies and test roots keep their own token-level rewrite law.
    pub fn with_assert_lines(mut self, on: bool) -> Self {
        self.assert_lines = on;
        self
    }

    /// Size switch: compile `require <code>, cond` as `assert cond`.
    pub fn with_require_as_assert(mut self, on: bool) -> Self {
        self.require_as_assert = on;
        self
    }

    /// M2-core (plan §8.6 item 3): inject the struct environment — visible
    /// schemas, parameter L1 types, declared return struct.
    pub fn with_structs(mut self, structs: StructEnv) -> Self {
        self.structs = structs;
        self
    }

    pub(super) fn struct_schema(&self, name: &str) -> Option<std::rc::Rc<crate::ir::StructSchema>> {
        self.structs.schema(name)
    }

    /// L1 sideband write: the known type of the value in slot `idx`.
    pub(super) fn set_slot_ty(&mut self, idx: u8, ty: crate::ir::L1Ty) {
        self.slot_tys.insert(idx, ty);
    }

    pub(super) fn slot_ty(&self, idx: u8) -> crate::ir::L1Ty {
        self.slot_tys
            .get(&idx)
            .cloned()
            .unwrap_or(crate::ir::L1Ty::Unknown)
    }

    /// L2 sideband write: explicit pinned annotation for slot `idx` (plan §3.2).
    pub(super) fn set_slot_pinned(&mut self, idx: u8, ty: crate::ir::L1Ty) {
        self.slot_pinned.insert(idx, ty);
    }

    pub(super) fn slot_pinned(&self, idx: u8) -> Option<crate::ir::L1Ty> {
        self.slot_pinned.get(&idx).cloned()
    }

    /// Control-flow join of two slot-type maps (plan §3.2): pinned slots keep
    /// their pinned type; unannotated slots keep `T` iff both paths agree on
    /// the same known `T`, keep `Unknown` iff both are `Unknown`, keep
    /// `Opaque` iff both are `Opaque` (C2: Opaque joins exactly like
    /// `Dynamic` joins), and otherwise degrade to `L1Ty::Dynamic`.
    pub(super) fn join_slot_tys(
        &self,
        a: &HashMap<u8, crate::ir::L1Ty>,
        b: &HashMap<u8, crate::ir::L1Ty>,
    ) -> HashMap<u8, crate::ir::L1Ty> {
        let mut keys: HashSet<u8> = self.slots.keys().copied().collect();
        keys.extend(a.keys().copied());
        keys.extend(b.keys().copied());
        let mut out = HashMap::new();
        for idx in keys {
            if let Some(pinned) = self.slot_pinned.get(&idx) {
                out.insert(idx, pinned.clone());
                continue;
            }
            let ta = a.get(&idx).cloned().unwrap_or(crate::ir::L1Ty::Unknown);
            let tb = b.get(&idx).cloned().unwrap_or(crate::ir::L1Ty::Unknown);
            match (&ta, &tb) {
                (crate::ir::L1Ty::Unknown, crate::ir::L1Ty::Unknown) => {}
                (crate::ir::L1Ty::Opaque, crate::ir::L1Ty::Opaque) => {
                    out.insert(idx, crate::ir::L1Ty::Opaque);
                }
                (x, y) if x.is_known() && x.exact_eq(y) => {
                    out.insert(idx, x.clone());
                }
                _ => {
                    out.insert(idx, crate::ir::L1Ty::Dynamic);
                }
            }
        }
        out
    }

    /// Structural state equality for `slot_tys` fixpoint convergence (unlike
    /// `L1Ty::exact_eq`, `Dynamic == Dynamic`, `Opaque == Opaque` and
    /// `Unknown == Unknown` here).
    pub(super) fn slot_tys_same_state(
        &self,
        a: &HashMap<u8, crate::ir::L1Ty>,
        b: &HashMap<u8, crate::ir::L1Ty>,
    ) -> bool {
        let mut keys: HashSet<u8> = self.slots.keys().copied().collect();
        keys.extend(a.keys().copied());
        keys.extend(b.keys().copied());
        for idx in keys {
            let ta = a.get(&idx).unwrap_or(&crate::ir::L1Ty::Unknown);
            let tb = b.get(&idx).unwrap_or(&crate::ir::L1Ty::Unknown);
            let same = match (ta, tb) {
                (crate::ir::L1Ty::Unknown, crate::ir::L1Ty::Unknown)
                | (crate::ir::L1Ty::Dynamic, crate::ir::L1Ty::Dynamic)
                | (crate::ir::L1Ty::Opaque, crate::ir::L1Ty::Opaque) => true,
                _ => ta.exact_eq(tb),
            };
            if !same {
                return false;
            }
        }
        true
    }

    /// Reserve one anonymous local slot for compiler-generated temporaries
    /// (struct decode walks, varlen rebuilds). The frame high-water law
    /// mirrors `bind_slot`: the cursor bumps and `local_max` never shrinks;
    /// temporaries are not block-scoped (a fragment needs its slot for its
    /// whole enclosing statement).
    pub(super) fn alloc_temp_slot(&mut self) -> Ret<u8> {
        let idx = self.local_alloc;
        if idx == u8::MAX {
            return Err(self.err_here("slot 255 exceeds limit (max slot index 255)"));
        }
        self.local_alloc += 1;
        if self.local_alloc > self.local_max {
            self.local_max = self.local_alloc;
        }
        self.slot_used.insert(idx);
        Ok(idx)
    }

    /// The `if`/`while` condition context: while active, a following `{`
    /// opens a block (never a `Name { .. }` composite literal).
    pub(super) fn with_cond_block_ctx<R>(
        &mut self,
        on: bool,
        f: impl FnOnce(&mut Self) -> Ret<R>,
    ) -> Ret<R> {
        let prev = self.cond_block_ctx;
        self.cond_block_ctx = on;
        let res = f(self);
        self.cond_block_ctx = prev;
        res
    }

    pub(super) fn in_cond_block_ctx(&self) -> bool {
        self.cond_block_ctx
    }

    pub fn parse(self) -> Ret<(IRNodeArray, SourceMap)> {
        self.parse_with_warnings()
            .map(|(irnodes, smap, _)| (irnodes, smap))
    }

    /// [`Self::parse`] plus the body-level warnings gathered on the way
    /// (T4: `()` functions called with arguments). FitSH compilation threads
    /// them into the contract-level warning list.
    pub fn parse_with_warnings(mut self) -> Ret<(IRNodeArray, SourceMap, Vec<String>)> {
        self.emit.irnode.push(push_empty());
        self.install_injected_libs()?;
        self.install_injected_consts()?;
        self.install_unit_fns()?;
        self.install_injected_params()?;

        let subs = self.parse_top_level_items()?;
        self.emit.irnode.subs.extend(subs);
        self.finalize_alloc()?;
        let ParserEmitV2 {
            irnode,
            source_map,
            warnings,
        } = self.emit;
        Ok((irnode, source_map, warnings))
    }

    fn install_injected_libs(&mut self) -> Rerr {
        if let Some(libs) = self.injected.ext_libs.take() {
            for (name, idx, addr) in libs {
                self.bind_lib(name, idx, addr)?;
            }
        }
        Ok(())
    }

    fn install_injected_consts(&mut self) -> Rerr {
        if let Some(consts) = self.injected.ext_consts.take() {
            for (name, node) in consts {
                let unit_view = SymbolEntryV2::Const(clone_box(node.as_ref()));
                self.register_const_symbol(name.clone(), node)?;
                // WP-C: injected consts are unit-scope — visible inside
                // spliced bodies (§3.2.3 resolution order step ②).
                self.unit_scope.insert(name, unit_view);
            }
        }
        Ok(())
    }

    /// WP-C: register the unit's function names (§3.2.3 step ②: unit scope
    /// = unit functions ∪ symbols, one namespace). A name that is already
    /// bound is **skipped here**, not reported: a cross-kind collision
    /// (const vs function, duplicate declaration) is a redeclaration error
    /// and the declaration-site checks own that diagnostic — this install
    /// only wires up the resolution order for well-formed units.
    fn install_unit_fns(&mut self) -> Rerr {
        let fns = std::mem::take(&mut self.unit_fns);
        for (idx, f) in fns.iter().enumerate() {
            if self.symbols.contains_key(&f.name) {
                continue;
            }
            self.symbols
                .insert(f.name.clone(), SymbolEntryV2::UnitFn(idx));
            self.unit_scope
                .insert(f.name.clone(), SymbolEntryV2::UnitFn(idx));
        }
        self.unit_fns = fns;
        Ok(())
    }

    fn install_injected_params(&mut self) -> Ret<()> {
        let Some(params) = self.injected.ext_params.take() else {
            return Ok(());
        };
        if params.is_empty() && self.injected.skip_empty_param_prelude {
            return Ok(());
        }
        let mut names = Vec::with_capacity(params.len());
        for (i, (name, ty)) in params.iter().enumerate() {
            if i > u8::MAX as usize {
                return errf!("param index {} overflow", i);
            }
            let idx = i as u8;
            self.bind_slot(name.clone(), idx, SlotKind::Param)?;
            // M2 L1 sideband (plan §8.6 item 3): a parameter's known type —
            // the struct schema when the signature carried one, otherwise
            // the scalar wire type. Unannotated parameters stay Unknown.
            let l1 = self
                .structs
                .param_l1
                .get(i)
                .cloned()
                .filter(|t| !matches!(t, crate::ir::L1Ty::Unknown))
                .unwrap_or_else(|| match ty {
                    crate::value::ValueTy::Tuple | crate::value::ValueTy::Compo => {
                        crate::ir::L1Ty::Unknown
                    }
                    t => crate::ir::L1Ty::Scalar(*t),
                });
            self.set_slot_ty(idx, l1);
            names.push(name.clone());
        }
        if !names.is_empty() {
            self.emit.source_map.register_param_names(names)?;
        }
        self.emit
            .source_map
            .register_param_prelude_count(params.len() as u8)?;
        self.emit
            .irnode
            .push(Self::build_param_prelude(params.len(), true)?);
        // Framed entry guards (plan §8.5/D-S12): every struct-typed
        // parameter of an ARMED framed boundary gets the value decode guard.
        // The arming decision is level policy (CHANGES C4, plan §2.4): L2
        // arms `external` entries only (on-chain callers are the
        // unenumerable edge; instance-internal callers are state-isolated,
        // ruling II-2), L3 arms the whole framed table (insurance tier,
        // C⑦), L0/L1 arm nothing — the declaration parser folds it into
        // `framed_entry`. The wire already delivered `Bytes` (cast_param at
        // the boundary), so the guard is the shape assert + eager address
        // checks + bool normalization — no TIS.
        if self.structs.framed_entry {
            let entry_guards: Vec<(u8, crate::ir::L1Ty)> = self
                .structs
                .param_l1
                .iter()
                .enumerate()
                .filter_map(|(i, l1)| match l1 {
                    crate::ir::L1Ty::Struct(_) | crate::ir::L1Ty::RefStruct(_) => {
                        Some((i as u8, l1.clone()))
                    }
                    _ => None,
                })
                .collect();
            for (slot, l1) in &entry_guards {
                let guard = match l1 {
                    crate::ir::L1Ty::Struct(schema) => self.build_entry_decode_guard(*slot, schema),
                    crate::ir::L1Ty::RefStruct(schema) => {
                        self.build_ref_entry_decode_guard(*slot, schema)
                    }
                    _ => unreachable!(),
                };
                self.emit.irnode.push(guard);
            }
            // C③④ container element walks (CHANGES C5-2/D4-a/D5-a): the
            // entry side of an armed boundary walks declared
            // `list<T>` / `map<K, V>` parameters element-by-element (map:
            // keys + values both). Bare `list`/`map` parameters carry no
            // container sideband (their L1 stays Unknown) and stay
            // unwalked — nothing declared, nothing to check.
            let container_params: Vec<(u8, crate::ir::L1Ty)> = self
                .structs
                .param_l1
                .iter()
                .enumerate()
                .filter(|(_, l1)| {
                    matches!(l1, crate::ir::L1Ty::List(_) | crate::ir::L1Ty::Map(_, _))
                })
                .map(|(i, l1)| (i as u8, l1.clone()))
                .collect();
            for (slot, l1) in &container_params {
                let get = push_local_get(*slot, s!(""));
                let walk = self.build_container_boundary_walk(get, l1, false)?;
                self.emit.irnode.push(walk);
            }
        }
        Ok(())
    }

    fn finalize_alloc(&mut self) -> Ret<()> {
        use Bytecode::*;
        if self.local_max == 0 {
            return Ok(());
        }
        let alloc = Box::new(IRNodeParam1 {
            hrtv: false,
            inst: ALLOC,
            para: self.local_max,
            text: s!(""),
        });
        let subs = &mut self.emit.irnode.subs;
        if subs.len() > 1 && subs[1].bytecode() == ALLOC as u8 {
            subs[1] = alloc;
        } else {
            subs[0] = alloc;
        }
        Ok(())
    }

    /// WP-R7 (REFACTOR-LIST §7): run `f` inside one block scope — the slot
    /// allocator's cursor is captured on entry and rolled back on exit (on
    /// error paths too), so sibling blocks reuse the same slot segment and
    /// the 255 hard-limit wall is only hit by *concurrent* locals (the limit
    /// check itself is unchanged). Names bound to the rolled-back slots go
    /// out of scope with the block.
    pub(super) fn with_block_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> Ret<R>) -> Ret<R> {
        self.scopes.push(ScopeMark {
            local_alloc: self.local_alloc,
            bound: Vec::new(),
        });
        let res = f(self);
        // Pop unconditionally (success and failure alike). An empty stack
        // here would mean an unbalanced push/pop — skip the rollback and
        // keep the pre-WP-R7 monotonic behavior instead of panicking.
        if let Some(mark) = self.scopes.pop() {
            self.rollback_scope(&mark);
        }
        res
    }

    /// WP-R7: restore the allocator captured by `mark`. Slot indices return
    /// to the free pool (`slot_used`), their mutability entries drop, and
    /// their names go out of scope — guarded by a `Slot(idx)` match so a
    /// name that is no longer bound to this very index (e.g. a spliced
    /// body's bindings whose `symbols` map was swapped back whole) is never
    /// removed from the caller's namespace.
    fn rollback_scope(&mut self, mark: &ScopeMark) {
        self.local_alloc = mark.local_alloc;
        for (name, idx) in &mark.bound {
            if matches!(
                self.symbols.get(name),
                Some(SymbolEntryV2::Slot(i)) if i == idx
            ) {
                self.symbols.remove(name);
            }
            self.slot_used.remove(idx);
            self.slots.remove(idx);
            self.slot_tys.remove(idx);
            self.slot_pinned.remove(idx);
        }
    }
}
