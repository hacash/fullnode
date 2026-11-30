//! D1①: a local slot that lands TWO different sub-128 static widths and is
//! read outside an `as bytes` view is a compile reject.
//!
//! Root cause (corpus `vm-tests` g12): the interpreter reads a local at the
//! VALUE's runtime tag width, the rv64 kernel at the slot's joined static
//! width. A slot that first holds a wide value (a block-local that dies) and
//! is then recycled for a narrow one reads back with two different widths on
//! the two channels, so one body would compute (and `as bytes`) two different
//! result widths: the measured A/B was 4 B vs 8 B. The mixed-u128 reject
//! (`plan.rs`) is the same stance for the top of the range; this is its
//! sub-128 sibling.
//!
//! The reject must NOT swallow:
//! - the view-only face (every read is an `as bytes` view — the dyn_w runtime
//!   width shadow replays the interpreter's last-assignment width);
//! - reads that only feed a comparison or arithmetic already dominated by a
//!   wider operand (the result width is identical either way — the
//!   HIP5/hacd200 corpus kernels rely on this);
//! - the pre-existing mixed-u128 / bool-ish rejects, which keep their own
//!   messages.
//!
//! WD1c (see the `if_else_chain_*` cases below): the same reject also covers
//! the corpus `rv64_differential::if_else_chain_and_conditional_writes` body
//! (`var cls = 0u64` + u8 branch writes + `cls * 10` → `out as bytes`). It is
//! NOT an over-reject: the interpreter emits 1 B for that view (runtime u8
//! tag) and the kernel 8 B (joined u64 cell) — measured on both faces.

use super::super::*;
use super::helpers::{compile_with_input, run_input_mode};

/// The corpus g12 minimum, verbatim in fitsh form: `t1` is a block-local
/// u64 that dies with the block, the frame slot is then recycled for the
/// u8 read of `data[3]`, and `97u32 - t3` is a width-observable read (the
/// interpreter computes it at u8/u32 width → 4 B, the kernel at the joined
/// u64 width → 8 B).
const WY_MIXED: &str = "var t0 = 1u64\n\
     if (t0 == 1u64) { var t1 = 78u64 }\n\
     var t3 = byte(data, 3)\n\
     var t4 = ((97u32) - (t3))\n\
     return (t4) as bytes";

/// Same body with the dead block-local pinned to its own slot (`$4`) — the
/// corpus migration shape. The recycled slot then never carries two widths
/// and the kernel is the interpreter's u32 result (4 bytes).
const WY_PINNED: &str = "var t0 = 1u64\n\
     if (t0 == 1u64) { var t1 $4 = 78u64 }\n\
     var t3 = byte(data, 3)\n\
     var t4 = ((97u32) - (t3))\n\
     return (t4) as bytes";

fn lower_err(body: &str) -> String {
    let (ir, _) = compile_with_input(body);
    match lower_body_with_input(&ir, true) {
        Ok(_) => panic!("expected a compile reject, body lowered: {body}"),
        Err(e) => e.to_string(),
    }
}

/// WY minimal reproduction: rejected, and the message names the slot and both
/// widths (the u128 reject's shape).
#[test]
fn wy_mixed_sub128_slot_is_rejected() {
    let err = lower_err(WY_MIXED);
    assert!(
        err.contains("outside the translatable kernel subset"),
        "{err}"
    );
    assert!(err.contains("local slot #2"), "{err}");
    assert!(
        err.contains("mixes sub-128 static widths 8 and 64"),
        "{err}"
    );
}

/// The pin removes the mix: compiles, and the kernel's result width is the
/// interpreter's (4 bytes = u32), not the joined 8.
#[test]
fn wy_pinned_slot_compiles_and_keeps_the_narrow_result() {
    let out = run_input_mode(WY_PINNED, &[1, 2, 3, 4, 5], Rv64Mode::Im);
    assert_eq!(
        out,
        93u32.to_be_bytes().to_vec(),
        "97u32 - data[3]=4 must stay u32"
    );
}

/// The pinned twin proves the reject targets the MIX, not the arithmetic:
/// the same expression with one static width per slot lowers and runs.
#[test]
fn pinned_twin_runs_to_the_interpreter_width() {
    let body = "var t3 = byte(data, 3)\nvar t4 = ((97u32) - (t3))\nreturn (t4) as bytes";
    let out = run_input_mode(body, &[1, 2, 3, 4, 5], Rv64Mode::Im);
    assert_eq!(out, 93u32.to_be_bytes().to_vec());
}

/// hacd200 shape: `total` carries a differently-widthed assignment in a
/// branch, but every read is the `as bytes` view plus a comparison the join
/// cannot change — the dyn_w shadow covers the view, so the body stays
/// compilable. The emitted length is the interpreter's (the LAST assignment
/// width), which is exactly what the shadow replays.
#[test]
fn view_only_mix_stays_compilable() {
    // plain branch assignments at two widths, viewed: the shadow replays
    // the LAST assignment's width on both paths (without it the view would
    // be pinned to the u64 join)
    let body = "var total = 0u8\nif byte(data, 0) == 1 { total = 300u64 }\nreturn total as bytes";
    let (ir, _) = compile_with_input(body);
    lower_body_with_input(&ir, true).expect("view-only mix must compile");
    assert_eq!(run_input_mode(body, &[0], Rv64Mode::Im), vec![0u8]);
    assert_eq!(run_input_mode(body, &[1], Rv64Mode::Im).len(), 8);

    // the corpus hacd200 statement, verbatim
    let hacd = "var total = 0u8\nif total < 1 { total = 1u64 }\nreturn total as bytes";
    let (ir, _) = compile_with_input(hacd);
    lower_body_with_input(&ir, true).expect("hacd200 `total` shape must compile");
}

/// A width-benign read: the branch widens the slot, but the only non-view
/// read is a comparison, whose result width (1 byte) is join-independent.
#[test]
fn comparison_only_reads_of_a_mixed_slot_stay_compilable() {
    let body = "var a = 2u8\nif a < 5u32 { a = 5u32 }\nvar r = 0u64\nif a == 5u64 { r = 1u64 }\nreturn r as bytes";
    let (ir, _) = compile_with_input(body);
    lower_body_with_input(&ir, true).expect("comparison-only reads must compile");
    let out = run_input_mode(body, &[], Rv64Mode::Im);
    assert_eq!(out, 1u64.to_be_bytes().to_vec());
}

/// A COPY of the mixed slot into an observed slot carries the runtime tag
/// width in the interpreter and the join in the kernel — the view of the
/// copy diverges, so it is part of the reject (not just arithmetic).
#[test]
fn copied_mixed_slot_into_a_viewed_slot_is_rejected() {
    let body = "var t0 = 1u64\n\
         if (t0 == 1u64) { var t1 = 78u64 }\n\
         var t3 = byte(data, 3)\n\
         var v = t3\n\
         return v as bytes";
    let err = lower_err(body);
    assert!(err.contains("local slot #"), "{err}");
    assert!(err.contains("mixes sub-128 static widths"), "{err}");
}

/// The corpus differential `if_else_chain_and_conditional_writes`
/// (`fullnodetest/vm-tests/tests/rv64_differential.rs`) body, verbatim: a
/// `0u64`-declared slot branch-overwritten with u8 literals and then READ in
/// arithmetic (`cls * 10`) whose result is viewed.
///
/// WD1c: this is the SAME divergence class as [`WY_MIXED`], not an
/// over-reject. The two real faces, measured (interp through the VM entry;
/// kernel by temporarily lifting the reject):
///
/// | face   | `out as bytes` (x = 0) | width |
/// |--------|------------------------|-------|
/// | interp | `[16]`                 | 1 B (the runtime u8 tag: `cls` is a U8 value) |
/// | kernel | `[0,0,0,0,0,0,0,16]`   | 8 B (the joined u64 cell) |
///
/// The corpus test only pins the KERNEL face (`pin()` never consults the
/// interpreter; its Rust model is u64), so it cannot see the divergence.
/// The two corpus-side fixes that restore agreement on BOTH faces are pinned
/// below: the `(out as u64)` view cast (already the form of the corpus'
/// interp-checked oracle twin) and the one-slot-one-width migration.
#[test]
fn if_else_chain_body_is_the_wy_divergence_class_and_rejects() {
    let err = lower_err(IF_ELSE_CHAIN);
    assert!(
        err.contains("outside the translatable kernel subset"),
        "{err}"
    );
    assert!(err.contains("local slot #2"), "{err}");
    assert!(
        err.contains("mixes sub-128 static widths 8 and 64"),
        "{err}"
    );
}

/// The migration that keeps the corpus' u64 model face: one static width per
/// slot (`cls` writes u64 literals only). It compiles and the kernel answers
/// the model's 8-byte face in every lowering mode — the interp face is 8 B
/// too (pinned in `machine::entry`), so this shape carries no divergence.
#[test]
fn if_else_chain_migrated_to_one_width_keeps_the_model_face() {
    assert_three_modes(IF_ELSE_CHAIN_MIGRATED, "one-slot-one-width");
}

/// The MINIMAL corpus-side fix: keep the narrow branch writes and pin the
/// observed byte boundary with the existing `as u64` cast. This is not a new
/// form — it is the shape the corpus' own interp-checked oracle test uses
/// (`rv64_oracle_ground.rs::g4_if_else_chain_and_value_if_agree`: same body,
/// `return (out as u64) as bytes`). The cast makes the view width a constant
/// on BOTH channels (interp `out` is a U8 value → `as u64` → 8 B; kernel cell
/// u64 → 8 B), so it is D1-clean under the same criterion.
#[test]
fn if_else_chain_cast_view_pins_the_observed_byte_boundary() {
    assert_three_modes(IF_ELSE_CHAIN_CAST_VIEW, "`(out as u64) as bytes`");
}

/// The corpus body's Rust model (the `pin()` reference in
/// `rv64_differential.rs`): u64 arithmetic, 8-byte BE face.
fn chain_model(x: u8) -> Vec<u8> {
    let cls = if x < 10 {
        1u64
    } else if x < 50 {
        2
    } else if x < 200 {
        3
    } else {
        4
    };
    let mut out = cls * 10;
    if x % 2 == 0 {
        out += 1;
    }
    if x % 3 == 0 {
        out += 5;
    }
    out.to_be_bytes().to_vec()
}

fn assert_three_modes(body: &str, what: &str) {
    let (ir, _) = compile_with_input(body);
    lower_body_with_input(&ir, true).unwrap_or_else(|e| panic!("{what} must compile: {e}"));
    for x in [0u8, 9, 10, 49, 50, 199, 200, 255] {
        let want = chain_model(x);
        for mode in [Rv64Mode::Im, Rv64Mode::Imc, Rv64Mode::ImcRemap] {
            assert_eq!(
                run_input_mode(body, &[x], mode),
                want,
                "{what}: mode {mode:?} diverged on input {x}"
            );
        }
    }
}

/// Corpus body, verbatim (slot #2 = `cls`: `0u64` + four u8 branch writes).
const IF_ELSE_CHAIN: &str = "var x = byte(data, 0)\n\
     var cls = 0u64\n\
     if x < 10 { cls = 1 } else {\n\
         if x < 50 { cls = 2 } else {\n\
             if x < 200 { cls = 3 } else { cls = 4 }\n\
         }\n\
     }\n\
     var out = cls * 10\n\
     if x % 2 == 0 { out += 1 }\n\
     if x % 3 == 0 { out += 5 }\n\
     return out as bytes";

/// The same body with the branch writes pinned to the declared u64 width.
const IF_ELSE_CHAIN_MIGRATED: &str = "var x = byte(data, 0)\n\
     var cls = 0u64\n\
     if x < 10 { cls = 1u64 } else {\n\
         if x < 50 { cls = 2u64 } else {\n\
             if x < 200 { cls = 3u64 } else { cls = 4u64 }\n\
         }\n\
     }\n\
     var out = cls * 10\n\
     if x % 2 == 0 { out += 1 }\n\
     if x % 3 == 0 { out += 5 }\n\
     return out as bytes";

/// The corpus oracle-ground form: the narrow writes stay, the view is cast.
const IF_ELSE_CHAIN_CAST_VIEW: &str = "var x = byte(data, 0)\n\
     var cls = 0u64\n\
     if x < 10 { cls = 1 } else {\n\
         if x < 50 { cls = 2 } else {\n\
             if x < 200 { cls = 3 } else { cls = 4 }\n\
         }\n\
     }\n\
     var out = cls * 10\n\
     if x % 2 == 0 { out += 1 }\n\
     if x % 3 == 0 { out += 5 }\n\
     return (out as u64) as bytes";

/// Bool-ish mixing is OUT of this ruling and must not be widened into the
/// new reject: a slot that a branch rebinds from a bool to a real width joins
/// to the bool-ish face (no static width) and keeps its pre-existing stance
/// (`as bytes` of a widthless value — not the mixed-width reject).
#[test]
fn bool_mixing_is_not_widened_into_the_reject() {
    let body = "var a = true\nif a { a = 5u64 } else { a = 5u8 }\nreturn a as bytes";
    let err = lower_err(body);
    assert!(err.contains("no static uint width"), "{err}");
    assert!(!err.contains("mixes sub-128 static widths"), "{err}");
}

/// Same for `nil`: a nil write carries no width, so a slot it shares stays
/// single-width and never reaches the mixed-width check.
#[test]
fn nil_mixing_is_not_widened_into_the_reject() {
    let body = "var a = nil\nif byte(data, 0) == 1 { a = 5u8 }\nreturn a as bytes";
    let (ir, _) = compile_with_input(body);
    lower_body_with_input(&ir, true).expect("nil mixing keeps its old stance");
}

/// D1b: the compound-assignment (`+=` / XOP-class) IMPLICIT SELF-READ is a
/// shadow-protected face, not an escape channel. The interpreter's XOP reads
/// the slot at the runtime tag width and stores at `max(current, rhs)`; the
/// `dyn_w` shadow replicates exactly that growth (`shadow_grow`), so the
/// `as bytes` view stays byte-identical on both channels — the corpus
/// differential test `narrow_put_compound_growth_matches_xop_join` has been
/// green since before D1①. D1b keeps these shapes compilable.
fn compiles(body: &str) {
    let (ir, _) = compile_with_input(body);
    if let Err(e) = lower_body_with_input(&ir, true) {
        panic!("body must compile, got reject: {body}\n{e}");
    }
}

/// The corpus `narrow_put_compound_growth_matches_xop_join` bodies, verbatim.
#[test]
fn corpus_xop_growth_forms_stay_compilable() {
    // growth above the narrow start (the slot lands u8 and u16)
    compiles("var e = 0\ne += 1000\nreturn (e as bytes)");
    // conditional growth: taken → u16 view, untaken → stays u8
    compiles("var e = 0\nif byte(data, 0) == 7 { e += 1000 }\nreturn (e as bytes)");
    // a narrow `+=` on a narrowed slot: 1001 → 0 (u8) then += 5 stays u8
    compiles("var e = 1001\ne = 0\ne += 5\nreturn (e as bytes)");
    // max/min fused update (the hacd200 `if 50 > nu { nu = 50 }` shape) on a
    // viewed mixed-width slot
    compiles("var e = 1001\ne = 0\nif 50 > e { e = 50 }\nreturn (e as bytes)");
    // constant-select fusion (every arm ≤ 255) on a viewed mixed-width slot
    compiles(
        "var s = 1001\nvar i = 0\nwhile i < 5 { i += 1\ns = 9\n\
         if i == 1 { s = 1 }\nif i == 2 { s = 2 }\nif i == 3 { s = 3 }\n\
         if i == 4 { s = 4 } }\nreturn (s as bytes)",
    );
    // an over-255 arm disqualifies the run — plain PUTs replay their widths
    compiles(
        "var s = 0\nvar i = 0\nwhile i < 5 { i += 1\ns = 9\n\
         if i == 1 { s = 1 }\nif i == 2 { s = 2 }\nif i == 3 { s = 3 }\n\
         if i == 4 { s = 1001 } }\nreturn (s as bytes)",
    );
}

/// The shadow really replays the interpreter's view width on the compilable
/// XOP shapes (not just "it compiles"): u8 value → 1 byte, growth → 2 bytes.
#[test]
fn corpus_xop_growth_views_keep_the_shadow_width() {
    let narrow = "var e = 1001\ne = 0\ne += 5\nreturn (e as bytes)";
    assert_eq!(run_input_mode(narrow, &[], Rv64Mode::Im), vec![5u8]);
    let cond = "var e = 0\nif byte(data, 0) == 7 { e += 1000 }\nreturn (e as bytes)";
    assert_eq!(
        run_input_mode(cond, &[7], Rv64Mode::Im),
        1000u16.to_be_bytes().to_vec()
    );
    assert_eq!(run_input_mode(cond, &[8], Rv64Mode::Im), vec![0u8]);
}

/// The near-miss boundary stays rejected: a DYNAMIC rhs (a read of another
/// mixed slot) still feeds the shadow's static growth (`shadow_grow` grows by
/// the rhs's STATIC join, the interpreter by its runtime tag width). Measured
/// on the pre-D1b lowering: the kernel view was the 8-byte
/// `[0,0,0,0,0,0,0,4]` where the interpreter's u8 `v += t3` view is `[4]` —
/// a real divergence, so the rhs read must keep propagating.
#[test]
fn xop_with_a_mixed_slot_rhs_is_still_rejected() {
    let body = "var t0 = 1u64\n\
         if (t0 == 1u64) { var t1 = 78u64 }\n\
         var t3 = byte(data, 3)\n\
         var v = 0u8\n\
         v += t3\n\
         return v as bytes";
    let err = lower_err(body);
    assert!(err.contains("mixes sub-128 static widths"), "{err}");
}

/// The mixed-u128 reject keeps its own message (unchanged by D1①).
#[test]
fn u128_mix_keeps_its_message() {
    let body = "var a = 1u128\nif a > 0u128 { a = 5u64 }\nreturn a as bytes";
    let err = lower_err(body);
    assert!(
        err.contains("a local slot mixes u128 and narrower values"),
        "{err}"
    );
    assert!(!err.contains("sub-128 static widths"), "{err}");
}
