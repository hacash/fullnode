//! Shared helper layer for the `vm::fitshc` unit-test suites (the
//! `*_tests.rs` siblings and the inline `#[cfg(test)]` mods of the parse
//! files).
//!
//! This module exists so each cross-suite test helper is defined exactly
//! once (they used to be copy-pasted per suite — `compile_err` alone lived
//! in ten files). Where two historical copies differ subtly — different
//! panic wording, different compile entries, different address-seed
//! offsets — BOTH variants are kept under distinct names instead of being
//! unified: the divergence is pinned behavior (each suite's failure text
//! and harness shape stays exactly as written). Suites import their
//! variant, aliased back to the historical local name, so test bodies are
//! unchanged.
//!
//! Families:
//! - [`compile_err`] / [`compile_ok`] — plain `crate::fitshc::compile`
//!   entry helpers; the suffixed variants (`compile_err_grammar`,
//!   `compile_err_keyword`, `compile_err_var_pin`, `compile_err_untyped`,
//!   `compile_err_unit_splice`, `compile_ok_l1`, `compile_ok_var_pin`)
//!   differ only in the pinned panic wording their suite was written with.
//! - [`compile_err_named`] / [`compile_ok_with_warnings`] — the
//!   named-address-override and warnings-returning compile faces.
//! - [`compile_err_gated`] / [`compile_switched`] — header_gate's
//!   LOADED-entry harness (feature master switch + `CalleeLib` override;
//!   different arity: takes the switch bool).
//! - [`compile_at_level`] / [`contract_at_level`] / [`function_code_at`] /
//!   [`function_code_at_level`] — the per-`GuardLevel` harnesses
//!   (historically triplicated under three names; the differences are
//!   pinned: c2_checks anchors a fixture filename that shows up in
//!   diagnostic texts, guard_level names the level in its panics,
//!   container_type does neither).
//! - [`function_code`] / [`function_code_expect_ok`] — compiled
//!   user-function bytes by name (differ in the compile-failure panic
//!   face: `unwrap` debug dump vs directed "expected compile ok" text).
//! - [`readable_addr`] / [`readable_addr_seed_at_9`] — deterministic
//!   addresses; the two seed DIFFERENT byte offsets, so the same arguments
//!   spell different addresses in the two suites — do not unify.

use crate::contract::{Contract, ContractSto};
use crate::fitshc::compiler::FlavorCompile;
use crate::lang::syntax::GuardLevel;

// ---------------------------------------------------------------------------
// compile_err family — compile `src` through the plain `compile` entry
// expecting failure, return the directed error text. Variants differ ONLY
// in the pinned panic wording.
// ---------------------------------------------------------------------------

/// Compile `src` expecting failure; the majority variant, used by the
/// c3_fold / c8_const / l1_modeling / container_type suites.
pub(crate) fn compile_err(src: &str) -> String {
    match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected compile failure, but succeeded for:\n{src}"),
        Err(e) => e.to_string(),
    }
}

/// grammar_consistency's variant ("expected compile error, got success:").
pub(crate) fn compile_err_grammar(src: &str) -> String {
    match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected compile error, got success:\n{src}"),
        Err(e) => e.to_string(),
    }
}

/// keyword_gate's variant ("expected a compile error:").
pub(crate) fn compile_err_keyword(src: &str) -> String {
    match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected a compile error:\n{src}"),
        Err(e) => e.to_string(),
    }
}

/// var_pin's variant ("expected compile error, but source compiled
/// successfully:").
pub(crate) fn compile_err_var_pin(src: &str) -> String {
    match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected compile error, but source compiled successfully:\n{src}"),
        Err(e) => e.to_string(),
    }
}

/// untyped_params' variant ("expected error: {src}", single-line wording).
pub(crate) fn compile_err_untyped(src: &str) -> String {
    match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected error: {src}"),
        Err(e) => e.to_string(),
    }
}

/// unit_splice's variant: routes through `compile_with_names` when named
/// address overrides are supplied, plain `compile` otherwise ("expected
/// compile error, got success:"). [`compile_err_unit_splice`] is its
/// spanless face.
pub(crate) fn compile_err_named(src: &str, addrs: &[(String, field::Address)]) -> String {
    let r = if addrs.is_empty() {
        crate::fitshc::compile(src)
    } else {
        crate::fitshc::compile_with_names(src, addrs)
    };
    match r {
        Ok(_) => panic!("expected compile error, got success:\n{src}"),
        Err(e) => e.to_string(),
    }
}

/// unit_splice's `compile_err(src)` face: [`compile_err_named`] with no
/// named overrides.
pub(crate) fn compile_err_unit_splice(src: &str) -> String {
    compile_err_named(src, &[])
}

/// header_gate's variant: compiles through the LOADED entry with the
/// header-check master switch at `enabled` (different arity — takes the
/// switch, not just source). Built on [`compile_switched`].
pub(crate) fn compile_err_gated(enabled: bool, src: &str) -> String {
    match compile_switched(enabled, src) {
        Ok(_) => panic!("expected compile failure, but succeeded for:\n{src}"),
        Err(e) => e,
    }
}

// ---------------------------------------------------------------------------
// compile_ok family — compile `src` expecting success. Variants differ in
// the pinned panic wording; `compile_ok_with_warnings` also returns the
// warnings list.
// ---------------------------------------------------------------------------

/// Compile `src` expecting success; the c3_fold / c8_const variant
/// ("expected compile success for: ... error:").
pub(crate) fn compile_ok(src: &str) {
    match crate::fitshc::compile(src) {
        Ok(_) => {}
        Err(e) => panic!("expected compile success for:\n{src}\nerror: {e}"),
    }
}

/// l1_modeling's variant ("expected compile ok, got: ... for:").
pub(crate) fn compile_ok_l1(src: &str) {
    if let Err(e) = crate::fitshc::compile(src) {
        panic!("expected compile ok, got:\n{e}\nfor:\n{src}");
    }
}

/// var_pin's variant ("expected source to compile, got error: ...").
pub(crate) fn compile_ok_var_pin(src: &str) {
    if let Err(e) = crate::fitshc::compile(src) {
        panic!("expected source to compile, got error: {e}\nsource:\n{src}");
    }
}

/// untyped_params' variant: the `compile_with_warnings` face — returns the
/// contract sto next to the warnings list (different return type, not a
/// void helper).
pub(crate) fn compile_ok_with_warnings(src: &str) -> (ContractSto, Vec<String>) {
    match crate::fitshc::compile_with_warnings(src) {
        Ok(((contract, _, _), warnings)) => (contract.into_sto(), warnings),
        Err(e) => panic!("{src}: {e}"),
    }
}

// ---------------------------------------------------------------------------
// function_code family — compiled bytes of user function `name`.
// ---------------------------------------------------------------------------

/// Compiled bytes of user function `name`; unwrap-based failure face
/// (`compile(..).unwrap()`). Used by struct_value / min_cast / c8_const /
/// c3_fold.
pub(crate) fn function_code(src: &str, name: &str) -> Vec<u8> {
    let (contract, ..) = crate::fitshc::compile(src).unwrap();
    let sto = contract.into_sto();
    let func = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
        .unwrap_or_else(|| panic!("compiled function {name}"));
    func.code_stuff.data.to_vec()
}

/// container_type's variant: the compile-failure face is a directed panic
/// ("expected compile ok, got: {e}") instead of `unwrap`'s Result debug
/// dump — kept distinct from [`function_code`].
pub(crate) fn function_code_expect_ok(src: &str, name: &str) -> Vec<u8> {
    let (contract, ..) =
        crate::fitshc::compile(src).unwrap_or_else(|e| panic!("expected compile ok, got: {e}"));
    let sto = contract.into_sto();
    let func = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
        .unwrap_or_else(|| panic!("compiled function {name}"));
    func.code_stuff.data.to_vec()
}

// ---------------------------------------------------------------------------
// Per-GuardLevel harnesses (historically triplicated under three names).
// ---------------------------------------------------------------------------

/// Compile `src` at guard level `level` (no headers, no addr overrides —
/// the vm-internal test shape `compile_with_rv64im_flavor_at_opts` exists
/// for). c2_checks' variant: anchored at fixture filename "c2_checks.fitsh"
/// (shows up in the diagnostic texts that suite pins).
pub(crate) fn compile_at_level(level: GuardLevel, src: &str) -> Result<(), String> {
    crate::fitshc::compiler::compile_with_rv64im_flavor_at_opts(
        Some("c2_checks.fitsh"),
        src,
        &[],
        &[],
        &[],
        false,
        &[],
        false,
        level,
        false,
        &[],
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// guard_level's per-level harness: full contract face, level named in the
/// panic ("expected compile ok at {level:?}"), no fixture filename.
pub(crate) fn contract_at_level(src: &str, level: GuardLevel) -> Contract {
    let fc = crate::fitshc::compile_with_rv64im_flavor_at_opts(
        None,
        src,
        &[],
        &[],
        &[],
        false,
        &[],
        false,
        level,
        false,
        &[],
    )
    .unwrap_or_else(|e| panic!("expected compile ok at {level:?}: {e}"));
    let (contract, ..) = fc.release;
    contract
}

/// guard_level's per-level function-bytes harness (panics name the level).
pub(crate) fn function_code_at(src: &str, name: &str, level: GuardLevel) -> Vec<u8> {
    let contract = contract_at_level(src, level);
    let sto = contract.into_sto();
    let func = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
        .unwrap_or_else(|| panic!("compiled function {name} at {level:?}"));
    func.code_stuff.data.to_vec()
}

/// CHANGES C4: compile one function's bytes at an explicit guard level (the
/// plain `compile` entry is pinned to the compiler default L2). The A10
/// container-annotation parity is LEVEL-RELATED since C5-2: L0/L1 keep the
/// zero-byte law (no boundary guards armed), L2+ carries the boundary walks
/// on `external` signatures ("annotation erasure waxes and wanes with the
/// guards").
///
/// container_type's variant: no fixture filename and no level in the panic
/// texts — kept distinct from [`function_code_at`].
pub(crate) fn function_code_at_level(src: &str, name: &str, level: GuardLevel) -> Vec<u8> {
    let fc = crate::fitshc::compile_with_rv64im_flavor_at_opts(
        None,
        src,
        &[],
        &[],
        &[],
        false,
        &[],
        false,
        level,
        false,
        &[],
    )
    .unwrap_or_else(|e| panic!("expected compile ok, got: {e}"));
    let (contract, ..) = fc.release;
    let sto = contract.into_sto();
    let func = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
        .unwrap_or_else(|| panic!("compiled function {name}"));
    func.code_stuff.data.to_vec()
}

// ---------------------------------------------------------------------------
// header_gate's LOADED-entry harness.
// ---------------------------------------------------------------------------

/// A readable CONTRACT-type address (the same shape header_check corpus
/// fixtures use); only the address TYPE matters for placeholder resolution.
pub(crate) const CADDR: &str = "Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9";

/// Compile `src` through the loaded entry with the feature master switch at
/// `enabled` — the shape `fitshc build` (default: false) and
/// `fitshc build --header-check` (true) produce. `library [CalleeLib]` /
/// `inherit [CalleeLib]` placeholders resolve through the addr override
/// (tests mode), like the test frontend's pass-2 backfill.
pub(crate) fn compile_switched(enabled: bool, src: &str) -> Result<FlavorCompile, String> {
    let (tokens, spans) = crate::lang::Tokenizer::new(src.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    crate::fitshc::compiler::compile_with_rv64im_flavor_loaded(
        Some("c8_gate.fitsh"),
        src,
        crate::fitshc::LoadedCompile {
            files: Vec::new(),
            file_lines: Vec::new(),
            tokens,
            spans,
            only: None,
            header_checks_enabled: enabled,
        },
        &[],
        &[],
        &[],
        true,
        &[(
            "CalleeLib".to_string(),
            field::Address::from_readable(CADDR).unwrap(),
        )],
        false,
        crate::lang::syntax::GuardLevel::L2,
        false,
        &[],
    )
    .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Deterministic addresses.
// ---------------------------------------------------------------------------

/// Deterministic contract address of `version` + its readable base58check
/// spelling. c9_wire's variant: the seed lands at byte offset 4.
pub(crate) fn readable_addr(version: u8, seed: u8) -> (field::Address, String) {
    let mut raw = [0u8; field::Address::SIZE];
    raw[0] = version;
    raw[4] = seed;
    let addr = field::Address::from(raw);
    (addr, addr.to_readable())
}

/// An address of the given version and its source spelling (readable
/// base58check). The seed lands mid-body (byte offset 9) so distinct seeds
/// give distinct addresses.
///
/// parse_top's addr_list_inline_tests variant — for the same `(version,
/// seed)` arguments this spells a DIFFERENT address than [`readable_addr`]
/// (seed at byte 9 vs byte 4); both faces are pinned by their suites.
pub(crate) fn readable_addr_seed_at_9(version: u8, seed: u8) -> (field::Address, String) {
    let mut bytes = [0u8; field::Address::SIZE];
    bytes[0] = version;
    bytes[9] = seed;
    let a = field::Address::from(bytes);
    (a, a.to_readable())
}
