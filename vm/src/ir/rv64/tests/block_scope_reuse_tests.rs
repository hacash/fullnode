//! WP-R7 (REFACTOR-LIST §7): block-scope slot reuse at the rv64 kernel
//! channel. The parser rolls block-local slot bindings back at block exit
//! (Lua freereg), so sibling blocks share one slot index. The rv64 pre-pass
//! is UNCHANGED by WP-R7: its monotone face map already implements the
//! boundary, because a recycled slot arrives carrying the dead lifetime's
//! face. It keeps ONE static face per slot — the frame cell is 8 bytes for
//! an int local and 16 bytes for a bytes/address (ptr, len) descriptor, and
//! the GET/PUT lowering shape follows the face — so the boundary is:
//!
//! - same-face rebinds share the cell correctly (identical lowering shape,
//!   sequential lifetimes; the parser guarantees each lifetime's reads sit
//!   inside its own block);
//! - cross-face scalar rebinds keep the pre-WP-R7 compile reject (same
//!   message); accepting them would lower one lifetime's loads/stores with
//!   the other lifetime's cell shape — silent wrong values;
//! - container binds require a fresh slot or the same live container (the
//!   dead binding's storage plan cannot be inherited).
//!
//! Every program these tests accept lowered byte-identically before WP-R7
//! only when it did not reuse; every program rejected here was a compile
//! error before WP-R7 slot reuse as well (with distinct slots the two
//! lifetimes never met one face map).

use super::super::*;

use super::helpers::{compile, run_e2e};

/// Sibling statement blocks each bind an int temporary: the second block
/// re-uses the first block's slot (same face → shared cell), the frame plan
/// covers exactly three locals (`s`, `i`, one recycled slot), and the kernel
/// computes the right sum through the shared cell.
#[test]
fn sibling_blocks_share_same_face_slot() {
    let body = "var s = 0u64\nvar i = 0u64\nwhile i < 4 { { var t = i * 2\ns += t }\n{ var u = i * 3\ns += u }\ni += 1 }\nreturn s as bytes";
    // slot reuse: t and u share one slot → ALLOC 3 (s, i, recycled); pre-R7
    // the two blocks would have allocated four locals.
    let (ir, bc) = compile(body);
    assert_eq!(bc[0], 0x7f, "body starts with ALLOC");
    assert_eq!(bc[1], 3, "frame locals: s, i, one shared temp slot");
    let _ = ir;
    // end-to-end: t = 0,2,4,6 and u = 0,3,6,9 over i = 0..4 → s = 30.
    let out = run_e2e(body, &[]);
    assert_eq!(out, 30u64.to_be_bytes().to_vec());
}

/// The same shared slot serving an int temporary and then a bytes temporary
/// keeps the one-face-per-slot compile reject — the pre-WP-R7 message, now
/// naming the cross-face REUSE (the two lifetimes never meet one face map,
/// but the cell cannot serve both shapes).
#[test]
fn cross_face_sibling_reuse_keeps_the_reject() {
    let body = "var i = 0u64\nwhile i < 2 { { var t = i + 1 }\n{ var b = \"x\" }\ni += 1 }\nreturn 0u64 as bytes";
    let (ir, _) = compile(body);
    let err = lower_body(&ir).unwrap_err().to_string();
    assert!(
        err.contains("used with conflicting types int vs bytes"),
        "{err}"
    );
}

/// A branch-local stain does not vanish from the kernel's view when the
/// branch exits: the parser rolls the NAME back, but the rv64 face map
/// keeps the slot's face (the frame cell must serve every byte ever
/// emitted against it, including the dead branch's). After an int
/// branch-local dies, a bytes sibling bind is a fresh bind on a recycled
/// slot — rejected by the cross-face rule, and the reject must name the
/// DEAD lifetime's face, proving the map (not the parser's live symbol
/// table) drove the check. A same-face variant compiles and runs.
#[test]
fn branch_local_stain_dies_with_the_branch() {
    // same-face: two sibling branches each bind an int local over the same
    // recycled slot — compiles, both lifetimes share the cell.
    let ok = "var s = 0u64\nvar i = 0u64\nwhile i < 3 { if i == 0 { var a = 5\ns += a } else { var b = 7\ns += b }\ni += 1 }\nreturn s as bytes";
    let out = run_e2e(ok, &[]);
    // i=0: a=5; i=1: b=7; i=2: b=7 → s = 19.
    assert_eq!(out, 19u64.to_be_bytes().to_vec());

    // cross-face: the bytes sibling over the int branch's recycled slot —
    // the reject names int (the dead branch lifetime) vs bytes.
    let mixed = "var i = 0u64\nwhile i < 2 { if i == 0 { var a = 5 } else { var b = \"x\" }\ni += 1 }\nreturn 0u64 as bytes";
    let (ir, _) = compile(mixed);
    let err = lower_body(&ir).unwrap_err().to_string();
    assert!(
        err.contains("used with conflicting types int vs bytes"),
        "{err}"
    );
}
