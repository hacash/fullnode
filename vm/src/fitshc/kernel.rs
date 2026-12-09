//! Native fitsh-body rv64im kernel compilation.
//!
//! A `function rv64im <name>(...) { <fitsh body> }` declaration compiles the
//! body through the ordinary fitsh front end ([`compile_body_with_macros`])
//! and lowers the resulting IR with the prototype RV64IM backend
//! ([`crate::ir::rv64`]) into an admitted calc container — no rust toolchain
//! involved. The pinned translatable subset of the backend defines what a
//! kernel body may contain; anything outside it is a compile-time error that
//! names the offending opcode.
//!
//! Both call paths share this entry:
//!
//! * the pure library path (`compile_with_rv64im` without an
//!   `external_rv64im` entry) lowers with [`Rv64imBodyMeta::default`];
//! * the CLI pre-lowers with metadata parsed from the body's leading
//!   `// fitshc:` comment block and injects the bytes via `external_rv64im`,
//!   so the same parser code runs in both cases.

use crate::calc::container::{self, CalcContainer};
use crate::calc::verify::verify_container_with_cap;
use crate::ir::rv64::{self, ARENA_SIZE_MAX, Rv64Mode};
use crate::lang::Tokenizer;
use crate::rt::{SpaceCap, Token, TokenSpan};
use crate::value::ValueTy;
use field::Address;
use sys::{Ret, errf};

use super::compile_body::compile_body_with_macros;
use super::state::MacroDef;

/// Build metadata for a fitsh kernel body (the `// fitshc:` equivalent).
///
/// Defaults: the smallest-code lowering (`ImcRemap`, consensus profile 2),
/// L1-sized IO defaults (`call_data_size` / `value_size` magnitudes) and a
/// 64 KiB memory window — the arena is declared at its maximum and the
/// kernel traps on exhaustion (a bounded-kernel guarantee, not a leak).
/// These are default sizes, not admission limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rv64imBodyMeta {
    /// Lowering mode. `Im` emits uncompressed profile 0; `Imc` and
    /// `ImcRemap` emit compressed profile 2 (`ImcRemap` is strictly
    /// smaller and is the default).
    pub mode: Rv64Mode,
    pub input_max: u16,
    pub output_max: u16,
    pub mem_kib: u32,
}

impl Default for Rv64imBodyMeta {
    fn default() -> Self {
        Self {
            mode: Rv64Mode::ImcRemap,
            input_max: SpaceCap::new(0).call_data_size as u16,
            output_max: SpaceCap::new(0).value_size as u16,
            mem_kib: 64,
        }
    }
}

/// Format ceiling for packing and verifying a calc container: the container
/// format's own maximum (the largest values the encoder and the verifier
/// accept), not a chain resource limit. The whole compiler build path (rust
/// kernels, `.hcf1`/`.elf` artifacts, fitsh kernel bodies) packs against
/// this single source; deploy-time capacity checks are independent of it.
pub fn format_space_cap() -> SpaceCap {
    let mut cap = SpaceCap::new(0);
    cap.calc_mem_kib_max = container::CALC_MEM_KIB_ENGINE_MAX;
    cap.calc_image_max = u16::MAX as usize;
    cap.call_data_size = u16::MAX as usize;
    cap.value_size = u16::MAX as usize;
    cap
}

impl Rv64imBodyMeta {
    /// Container profile byte for the lowering mode.
    pub fn profile_byte(&self) -> u8 {
        match self.mode {
            Rv64Mode::Im => container::CALC_PROFILE_RV64IM,
            _ => container::CALC_PROFILE_RV64IMC,
        }
    }

    // Golden T7 C8: the former `validate` compile-time pre-check of the
    // declared IO/memory sizes is retired — packing and verification catch
    // every out-of-range declaration deterministically (see the t7_c8_* tests).
}

/// Compile one fitsh kernel body to verified calc-container bytes.
///
/// `body_tokens` are the tokens inside the braces (no `// fitshc:` comments —
/// the tokenizer already dropped them; metadata arrives via `meta`).
/// `arg_name` is the declared parameter name (`Some` for the
/// `(data: bytes)` form); the IR-level prelude binds it to slot 0 and the
/// lowering maps that slot to the ABI input registers.
// P1 exception (clippy::too_many_arguments): internal fitshc→vm compile-pipeline channel (tokens/spans/cap/audit bits); a local refactor would ripple across the whole compile chain
#[allow(clippy::too_many_arguments)]
pub fn compile_rv64im_body_kernel(
    name: &str,
    body_tokens: Vec<Token>,
    arg_name: Option<&str>,
    libs: &[(String, Address)],
    consts: &[(String, Box<dyn crate::ir::IRNode>)],
    macros: &[MacroDef],
    meta: &Rv64imBodyMeta,
    cap: &SpaceCap,
) -> Ret<Vec<u8>> {
    compile_rv64im_body_kernel_with_spans(
        name,
        body_tokens,
        &[],
        arg_name,
        libs,
        consts,
        macros,
        meta,
        cap,
    )
}

/// P2-D03 T1: same with the tokenizer's parallel span table — body-level
/// errors (`cannot find symbol`, subset rejects, …) carry `{line}:{col}`.
/// Token stream and compiled bytes are identical to
/// [`compile_rv64im_body_kernel`].
#[allow(clippy::too_many_arguments)]
pub fn compile_rv64im_body_kernel_with_spans(
    name: &str,
    body_tokens: Vec<Token>,
    body_spans: &[TokenSpan],
    arg_name: Option<&str>,
    libs: &[(String, Address)],
    consts: &[(String, Box<dyn crate::ir::IRNode>)],
    macros: &[MacroDef],
    meta: &Rv64imBodyMeta,
    cap: &SpaceCap,
) -> Ret<Vec<u8>> {
    compile_rv64im_body_kernel_at(
        name,
        body_tokens,
        body_spans,
        arg_name,
        libs,
        consts,
        macros,
        meta,
        cap,
        None,
        // C3-R2: the public span-table API keeps the mainline behavior —
        // an empty struct table (external callers).
        &Default::default(),
    )
}

/// P2-D03 T1: variant with the source-file name for `{file}:{line}:{col}`
/// error prefixes (CLI entry).
///
/// C3-R2 (CHANGES C3): `structs` is the unit's struct table under the real
/// D-S20 scope law — the file-level table plus the containing block's table,
/// built by `parse_top::kernel_struct_env_for_kernel` (CLI pre-lowering) or
/// `ParseState::struct_env_for_kernel` (library path). Before C3 the
/// hard-coded empty table here made the struct grammar invisible inside
/// kernel bodies (the C3 root cause ①). The public span-table APIs
/// ([`compile_rv64im_body_kernel`] / [`compile_rv64im_body_kernel_with_spans`])
/// keep the mainline behavior — an empty table — for external callers.
#[allow(clippy::too_many_arguments)]
pub fn compile_rv64im_body_kernel_at(
    name: &str,
    body_tokens: Vec<Token>,
    body_spans: &[TokenSpan],
    arg_name: Option<&str>,
    libs: &[(String, Address)],
    consts: &[(String, Box<dyn crate::ir::IRNode>)],
    macros: &[MacroDef],
    meta: &Rv64imBodyMeta,
    cap: &SpaceCap,
    file: Option<&str>,
    structs: &super::compile_body::StructEnv,
) -> Ret<Vec<u8>> {
    // Golden T7 C8: the container-format ceiling is NOT re-checked here —
    // the declared sizes ride into packing and the pack/verify stage rejects
    // any out-of-range value deterministically (decode's invariants /
    // verify_header: `mem_kib out of range`, `io size invalid`, `not
    // admitted`). No compile-time pre-check, no silent pass.
    let args: Vec<(String, ValueTy)> = arg_name
        .map(|n| (n.to_string(), ValueTy::Bytes))
        .into_iter()
        .collect();
    // is_ircode=false: the rv64 lowering consumes the IRNodeArray directly;
    // the HVM bytecode channel would additionally require the runtime-IR
    // conversion, which the kernel subset never needs.
    let mut kernel_warnings = Vec::new();
    let libs_some: Vec<super::compile_body::LibSlotEntry> = libs
        .iter()
        .enumerate()
        .map(|(i, (n, a))| (n.clone(), i as u8, Some(*a)))
        .collect();
    let (ir, _compiled, _smap) = compile_body_with_macros(
        body_tokens,
        args,
        &libs_some,
        consts,
        false,
        macros,
        body_spans,
        file,
        // call_table: kernel bodies check nothing (T3 call_table
        // disabled here); trailing false = T6 main-call bodies never
        // got a param prelude injected on this path. WP-C: kernels
        // carry no compilation unit — no splicing.
        &Default::default(),
        &mut kernel_warnings,
        false,
        Vec::new(),
        // WP5 (C-2): kernel bodies never take the assert-lines rewrite.
        false,
        false,
        // C3-R2: the unit's struct table flows in from the caller (mainline
        // hard-coded `&Default::default()` — the empty table was the C3
        // root cause: every struct construct died at the grammar-visibility
        // error before the rv64 backend was ever reached).
        structs,
    )
    .map_err(|e| sys::Error::fault(format!("rv64im kernel '{name}': {e}")))?;
    // Arena budget: the memory window is [CODE_BASE, CODE_BASE + mem_kib·1K)
    // and the arena must end far enough below the IO+stack region that the
    // layout fits (guest_end + guard + stack ≤ output_base, with up to 15 B
    // of alignment loss on each IO base). ARENA_SIZE_MAX is the calibration
    // for the L1 ceilings with small IO; a large input/output declaration
    // shrinks the arena (kernels trap on exhaustion instead of failing
    // admission).
    const STACK_GAP: u64 = crate::calc::CALC_STACK_GUARD + crate::calc::CALC_STACK_SIZE;
    let arena_budget = (meta.mem_kib as u64)
        .saturating_mul(1024)
        .saturating_sub(rv64::ARENA_BASE - crate::calc::container::CODE_BASE)
        .saturating_sub(meta.input_max as u64)
        .saturating_sub(meta.output_max as u64)
        .saturating_sub(STACK_GAP)
        .saturating_sub(30); // (& !15) alignment loss on both IO bases
    if arena_budget < 1024 {
        return errf!(
            "rv64im kernel '{name}': mem_kib {} leaves no arena room (need ≥ {} KiB total)",
            meta.mem_kib,
            (rv64::ARENA_BASE
                + meta.input_max as u64
                + meta.output_max as u64
                + STACK_GAP
                + 1024
                + 64)
                .div_ceil(1024)
        );
    }
    let arena_size = ARENA_SIZE_MAX.min(arena_budget);
    // task 7: the per-grow heap segment cap rides the same parameter
    // channel as the arena budget — the live SpaceCap field, never a
    // kernel-side literal
    let lo = rv64::lower_body_mode_arena_heap(
        &ir,
        arg_name.is_some(),
        meta.mode,
        arena_size,
        cap.heap_grow_segment,
    )
    .map_err(|e| {
        sys::Error::fault(annotate_backend_reject(&format!(
            "rv64im kernel '{name}': {e}"
        )))
    })?;
    let container = lo
        .pack_segments_profile(
            cap,
            meta.mem_kib,
            meta.input_max,
            meta.output_max,
            meta.profile_byte(),
        )
        .map_err(|e| sys::Error::fault(format!("rv64im kernel '{name}': {e}")))?;
    verify_container_with_cap(&container, cap)
        .map_err(|e| sys::Error::fault(format!("rv64im kernel '{name}': {e}")))?;
    let buf = container
        .encode()
        .map_err(|e| sys::Error::fault(format!("rv64im kernel '{name}': {e}")))?;
    Ok(buf)
}

/// Tokenize raw fitsh body source (`Tokenizer::parse` with the error mapped
/// to a fault). Convenience for callers that hold kernel body TEXT and need
/// the token stream the `compile_rv64im_body_kernel*` family consumes; no
/// span table is produced (use `Tokenizer::parse_with_spans` when spans are
/// needed).
pub fn tokenize_body(body: &str) -> Ret<Vec<Token>> {
    Tokenizer::new(body.as_bytes())
        .parse()
        .map_err(|e| sys::Error::fault(e.to_string()))
}

/// P2-D03 T9/T2: user-facing rewrite of backend-reject messages at the
/// fitshc error boundary (pure message rewriting; no accept/reject semantics
/// change; the rv64 backend's own messages stay byte-identical for direct
/// lowering callers like the oracle/C3 harnesses).
///
/// * T9 — the expression-nesting reject gains the split hint.
/// * T2 — `opcode {X} is outside the translatable kernel subset` is
///   translated to the source-level construct for the opcodes in
///   [`OP_CONSTRUCT`]. Opcodes not in the table pass through verbatim — in
///   particular the u128 reject family, which external suites pin by the
///   `CU128` name.
pub fn annotate_backend_reject(msg: &str) -> String {
    const NESTING: &str =
        "expression nesting exceeds the 8-value register pool (kernel subset limit)";
    if let Some(idx) = msg.find(NESTING) {
        let cut = idx + NESTING.len();
        let mut out = String::with_capacity(msg.len() + 96);
        out.push_str(&msg[..cut]);
        out.push_str(
            "; hint: split the expression with intermediate variables \
             (e.g. `var t1 = a + b`) so fewer operands are live at once",
        );
        out.push_str(&msg[cut..]);
        return out;
    }

    const REJECT_MARK: &str = " is outside the translatable kernel subset";
    if let Some(pos) = msg.find(REJECT_MARK) {
        // `...: rv64 lower: opcode {OP}` + mark.
        if let Some(op_start) = msg[..pos].rfind("opcode ") {
            let op = &msg[op_start + "opcode ".len()..pos];
            if let Some((desc, hint)) = op_construct(op) {
                // Everything before `rv64 lower:` is the kernel-name prefix
                // (`rv64im kernel '{name}': `) — keep it (external suites
                // assert it).
                let head = &msg[..op_start.saturating_sub("rv64 lower: ".len())];
                let head = if head.is_empty() { "" } else { head };
                return format!("{head}the kernel subset does not support {desc}; hint: {hint}");
            }
        }
    }
    msg.to_string()
}

/// IR opcode (Debug name) → the user-facing source construct it comes from,
/// with an actionable hint. Conservative table: only opcodes whose source
/// construct is unambiguous. `**` (POW) is in the subset, so no entry is
/// needed for it despite doc 66 §3's provisional `IRPOW` name.
///
/// P3-V2IMPL (A-25 M1): the compo-list v2 shape set LOWERS in-shape
/// (`[e0..eN-1]` creation / `[]` / append / item_get / clear / length /
/// has_key on list VARIABLES). T17 (the arena container model) added the
/// general list VALUE forms — alias/re-bind/CLONE, nested elements (the
/// runtime CastBeValueFail 76 face), TAKEFIRST/TAKELAST, MERGE, the true
/// shifting INSERT/REMOVE, KEYS/VALUES(list) (CompoOpNotMatch 83), list
/// EQ/NEQ, the list cast/ordered-compare/XOP fault faces and the CHOOSE
/// descriptor select. The rows below describe only the shapes that still
/// reject (non-variable receivers, unrepresentable element widths, may-Nil
/// stores, tuples).
const OP_CONSTRUCT: &[(&str, &str, &str)] = &[
    (
        "ITEMGET",
        // doc 73 E6 correction: `data[i]` on a bytes receiver is a RUNTIME
        // CompoOpNotMatch(83) on the interpreter, not an indexing form —
        // the kernel subset rejects it at compile time instead
        "indexing a value that is not a list variable (`data[i]` indexes \
         bytes, which the interpreter rejects at run time)",
        "read fixed byte positions with `byte(data, i)`, take whole ranges \
         with buf_left/buf_right/cut, and index only list variables \
         (`var l = [..]; l[i]`)",
    ),
    (
        "PACKLIST",
        "a list construction that escapes the supported list shapes (more \
         items than the block budget (128 at u8..u64 width, 64 at u128 \
         width), mixed element widths, or an element that may be Nil)",
        "lists support up to 128 unconditional uint elements at u8..u64 \
         width (64 at u128 width) — make every element an \
         unconditionally-assigned uint of one width",
    ),
    (
        "NEWLIST",
        "an empty list literal (`[]` / new_list()) used as a value instead \
         of bound to a variable",
        "bind the list first (`var w = []`) and mutate it with append/clear",
    ),
    (
        "APPEND",
        "append into a value that is not a list variable",
        "append(l, v) requires `l` to be a list variable created with \
         `[..]` or `[]` (appending into expressions or parameters is not \
         supported)",
    ),
    (
        "CLEAR",
        "clear of a value that is not a list variable",
        "clear(l) requires `l` to be a list variable created with `[..]` \
         or `[]`",
    ),
    (
        "LENGTH",
        "length() of a value that is not a list variable",
        "length(l) requires `l` to be a list variable created with `[..]` \
         or `[]` (for byte strings use size(b))",
    ),
    (
        "HASKEY",
        "has_key() of a value that is not a list variable",
        "has_key(l, i) requires `l` to be a list variable created with \
         `[..]` or `[]`",
    ),
    (
        "INSERT",
        "an insertion into a value that is not a list or map variable, or a \
         list insert whose index or value is not a definite uint",
        "lists support `insert(l, i, v)` with a u64 index and a u64 value \
         (pair it with remove(l, i) for a shifting edit); maps support \
         `insert(m, k, v)` freely",
    ),
    (
        "PACKTUPLE",
        "tuple construction (tuple { .. })",
        "the kernel subset has no tuples — return values one at a time or pack \
         them into bytes",
    ),
    (
        "CALL",
        "calling another contract function",
        "inline the callee's body, or move shared code into the kernel",
    ),
];

fn op_construct(op: &str) -> Option<(&'static str, &'static str)> {
    OP_CONSTRUCT
        .iter()
        .find(|(name, _, _)| *name == op)
        .map(|(_, desc, hint)| (*desc, *hint))
}

/// Decode the compiled container (for artifact reporting).
pub fn decode_container(bytes: &[u8]) -> Ret<CalcContainer> {
    let (c, used) =
        container::CalcContainer::decode(bytes).map_err(|e| sys::Error::fault(e.to_string()))?;
    if used != bytes.len() {
        return errf!("calc container trailing bytes");
    }
    Ok(c)
}

#[cfg(test)]
mod annotate_tests {
    use super::annotate_backend_reject;

    #[test]
    fn nesting_reject_appends_split_hint() {
        let m = annotate_backend_reject(
            "rv64im kernel 'k': rv64 lower: expression nesting exceeds the \
             8-value register pool (kernel subset limit)",
        );
        assert!(m.contains("nesting exceeds"), "{m}");
        assert!(
            m.contains("hint: split the expression with intermediate"),
            "{m}"
        );
    }

    #[test]
    fn itemget_reject_is_translated_with_prefix_kept() {
        let m = annotate_backend_reject(
            "rv64im kernel 'fold': rv64 lower: opcode ITEMGET is outside the \
             translatable kernel subset",
        );
        assert!(m.starts_with("rv64im kernel 'fold': "), "{m}");
        // P3-V2IMPL: the desc names the bytes-receiver runtime mismatch
        // (doc 73 E6 correction) — indexing bytes is not a subset form
        assert!(m.contains("not a list variable"), "{m}");
        assert!(m.contains("hint: read fixed byte positions"), "{m}");
        assert!(!m.contains("opcode"), "{m}");
    }

    #[test]
    fn list_escape_rows_translate_with_reason() {
        // P3-V2IMPL: the escape paths keep the canonical backend text (the
        // fitshc boundary rewrites them); each row names the construct and
        // the escape reason
        for (op, needle) in [
            ("PACKLIST", "escapes the supported list shapes"),
            ("NEWLIST", "used as a value instead of bound"),
            ("APPEND", "not a list variable"),
            ("CLEAR", "not a list variable"),
            ("LENGTH", "not a list variable"),
            ("HASKEY", "not a list variable"),
        ] {
            let raw = format!(
                "rv64im kernel 'k': rv64 lower: opcode {op} is outside the \
                 translatable kernel subset"
            );
            let m = annotate_backend_reject(&raw);
            assert!(m.contains(needle), "{op}: {m}");
            assert!(!m.contains("opcode"), "{op}: {m}");
        }
    }

    #[test]
    fn unmapped_opcodes_pass_through_verbatim() {
        // The CU128 family is pinned by external suites via the opcode name.
        let raw = "rv64im kernel 'k': rv64 lower: opcode CU128 is outside the \
                   translatable kernel subset";
        assert_eq!(annotate_backend_reject(raw), raw);
        let raw2 = "rv64im kernel 'k': rv64 lower: u128 values are not in the kernel subset";
        assert_eq!(annotate_backend_reject(raw2), raw2);
    }

    #[test]
    fn unknown_messages_pass_through() {
        let raw = "rv64im kernel 'k': rv64 lower: value stack not empty at function end";
        assert_eq!(annotate_backend_reject(raw), raw);
    }

    /// Golden T7 C8 (misuse proof): a mem_kib above the container format's
    /// engine ceiling is NOT rejected by a compile-time pre-check anymore —
    /// it rides into packing and the pack/verify stage rejects it
    /// deterministically (decode invariants inside `pack_container`).
    #[test]
    fn t7_c8_oversized_mem_kib_rejected_at_pack_verify() {
        use super::{
            Rv64imBodyMeta, compile_rv64im_body_kernel_at, format_space_cap, tokenize_body,
        };
        let body = tokenize_body("return data").unwrap();
        let meta = Rv64imBodyMeta {
            mem_kib: 4_000_000,
            ..Default::default()
        };
        let err = match compile_rv64im_body_kernel_at(
            "k",
            body,
            &[],
            Some("data"),
            &[],
            &[],
            &[],
            &meta,
            &format_space_cap(),
            None,
            &Default::default(), // C3-R2: empty struct table (no struct grammar here)
        ) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("mem_kib above the engine ceiling must fail"),
        };
        assert!(
            err.contains("calc container mem_kib out of range"),
            "pack/verify rejection expected, got: {err}"
        );
        assert!(
            !err.contains("outside ["),
            "no pre-check wording may remain: {err}"
        );
    }

    /// Golden T7 C8 (misuse proof): `output_max = 0` lands at the pack/verify
    /// stage too (`io size invalid` from the container invariants).
    #[test]
    fn t7_c8_zero_output_max_rejected_at_pack_verify() {
        use super::{
            Rv64imBodyMeta, compile_rv64im_body_kernel_at, format_space_cap, tokenize_body,
        };
        let body = tokenize_body("return data").unwrap();
        let meta = Rv64imBodyMeta {
            output_max: 0,
            ..Default::default()
        };
        let err = match compile_rv64im_body_kernel_at(
            "k",
            body,
            &[],
            Some("data"),
            &[],
            &[],
            &[],
            &meta,
            &format_space_cap(),
            None,
            &Default::default(), // C3-R2: empty struct table (no struct grammar here)
        ) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("output_max = 0 must fail"),
        };
        assert!(
            err.contains("calc container io size invalid"),
            "pack/verify rejection expected, got: {err}"
        );
    }
}
