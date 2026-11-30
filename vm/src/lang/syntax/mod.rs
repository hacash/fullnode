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
mod context;
mod cursor;
mod expr;
mod splice;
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
        for (i, (name, _ty)) in params.iter().enumerate() {
            if i > u8::MAX as usize {
                return errf!("param index {} overflow", i);
            }
            let idx = i as u8;
            self.bind_slot(name.clone(), idx, SlotKind::Param)?;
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
        }
    }
}
