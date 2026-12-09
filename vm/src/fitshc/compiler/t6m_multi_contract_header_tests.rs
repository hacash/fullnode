//! T6M (HVM): multi-contract files × T3 header checks. Each `contract`
//! block of one file checks against its own functions and its own direct
//! inherit / library references only — a sibling block's functions, parents
//! or libraries never leak into another block's check surface, while a
//! header referenced by either block (name mismatch included) is checked.
use super::*;
use crate::fitshc::ExternalHeader;

fn header(name: &str, text: &str) -> ExternalHeader {
    ExternalHeader {
        name: name.to_string(),
        file: format!("{name}.fitsh"),
        text: text.to_string(),
    }
}

fn compile_with(entry: &str, headers: &[ExternalHeader]) -> Ret<(FitshCompileOutput, Vec<String>)> {
    compile_with_rv64im_flavor_at_opts(
        Some("multi.fitsh"),
        entry,
        &[],
        &[],
        headers,
        false,
        &super::t3_header_call_tests::t3_addrs(),
        false,
        crate::lang::syntax::GuardLevel::L2,
        false,
        &[],
    )
    .map(|fc| (fc.release, fc.warnings))
}

fn err_of(entry: &str, headers: &[ExternalHeader]) -> String {
    match compile_with(entry, headers) {
        Ok(_) => panic!("expected error:\n{entry}"),
        Err(e) => e.to_string(),
    }
}

/// The header of A's parent `B`: declares `bhelp` but not `b_only`
/// (`b_only` exists only in the in-file block B).
const B_HEADER: &str =
    "pragma fitsh 1.0.0\ncontract B {\n    function bhelp(a: u64) -> u64 { return a }\n}\n";
/// The header of B's own parent `Q` (only block B references it).
const Q_HEADER: &str =
    "pragma fitsh 1.0.0\ncontract Q {\n    function qf() -> u64 { return 1 }\n}\n";
/// A library header shared by both blocks.
const L_HEADER: &str = "pragma fitsh 1.0.0\ncontract L {\n    function echo8(x: bytes) -> bytes { return x }\n    function combine(a: u64, b: u64) -> bytes { return 0x }\n}\n";

/// One file, two contract blocks: A (inherits B, library L) first, then
/// B (inherits Q, library L) with its own functions.
fn two_blocks(a_body: &str, b_fns: &str) -> String {
    format!(
        "pragma fitsh 1.0.0\ncontract A {{\n    inherit [B]\n    library [L]\n    function external run(x: bytes) -> bytes {{\n        {a_body}\n        return x\n    }}\n}}\ncontract B {{\n    inherit [Q]\n    library [L]\n{b_fns}\n}}\n"
    )
}

const B_FNS: &str = "    function bhelp(a: u64) -> u64 { return a }\n    function b_only() { }\n";

// ---------------- positive: own scope resolves ----------------

/// `super.bhelp` resolves through A's own direct parent B (header
/// supplied) even though B is also an in-file block.
#[test]
fn super_resolves_through_own_parent_in_multi_contract_file() {
    let entry = two_blocks("super.bhelp(1)", B_FNS);
    compile_with(&entry, &[header("B", B_HEADER), header("L", L_HEADER)])
        .unwrap_or_else(|e| panic!("{e}"));
}

/// `this.x` / `upper.x` see this contract plus the direct parents.
#[test]
fn this_and_upper_resolve_through_own_parent() {
    for body in ["this.bhelp(1)", "upper.bhelp(1)"] {
        let entry = two_blocks(body, B_FNS);
        compile_with(&entry, &[header("B", B_HEADER), header("L", L_HEADER)])
            .unwrap_or_else(|e| panic!("{body}: {e}"));
    }
}

// ---------------- negative: no sibling leakage ----------------

/// B's in-file functions are not in A's own-function table: `self.b_only`
/// inside A must fail the named-target check (it used to pass when the
/// call table was built from the whole file).
#[test]
fn sibling_block_functions_do_not_leak_into_self_checks() {
    let entry = two_blocks("self.b_only()", B_FNS);
    let err = err_of(&entry, &[header("B", B_HEADER), header("L", L_HEADER)]);
    assert!(
        err.contains("function 'b_only' not found in this contract"),
        "{err}"
    );
    assert!(err.contains("self.b_only"), "{err}");
}

/// A's `super` set is A's direct parents only: `super.qf` (qf belongs to
/// Q, the parent of block B) must not resolve through the sibling's
/// parent. Same for `this`/`upper`.
#[test]
fn sibling_block_parent_does_not_leak_into_super_checks() {
    for body in ["super.qf()", "this.qf()", "upper.qf()"] {
        let entry = two_blocks(body, B_FNS);
        let err = err_of(
            &entry,
            &[
                header("B", B_HEADER),
                header("Q", Q_HEADER),
                header("L", L_HEADER),
            ],
        );
        assert!(err.contains("function 'qf' not found"), "{body}: {err}");
    }
}

/// Symmetric: block B checks against its own parents only. `super.bhelp`
/// inside B errors because B's parent is Q (bhelp is B's own function,
/// declared by A's parent header B — the leak would silence this).
#[test]
fn second_block_checks_against_its_own_parents_only() {
    let entry = two_blocks(
        "log('a', 1)",
        "    function bhelp(a: u64) -> u64 { return a }\n    function bsuper() -> u64 { return super.bhelp(2) }\n",
    );
    let err = err_of(
        &entry,
        &[
            header("B", B_HEADER),
            header("Q", Q_HEADER),
            header("L", L_HEADER),
        ],
    );
    assert!(
        err.contains("function 'bhelp' not found in parent contracts (Q)"),
        "{err}"
    );
}

// ---------------- header reject rules across blocks ----------------

/// A header name mismatch is rejected no matter which block references
/// the header — here the mismatched header belongs to block B's parent
/// Q, and the compile still fails before any block is accepted.
#[test]
fn header_name_mismatch_checked_for_second_block_reference() {
    let bad_q = header(
        "Q",
        "pragma fitsh 1.0.0\ncontract NotQ {\n    function qf() -> u64 { return 1 }\n}\n",
    );
    let entry = two_blocks("log('a', 1)", B_FNS);
    let err = err_of(
        &entry,
        &[header("B", B_HEADER), bad_q, header("L", L_HEADER)],
    );
    assert!(err.contains("declares contract 'NotQ'"), "{err}");
    assert!(err.contains("references it as 'Q'"), "{err}");

    // The library referenced by both blocks is checked just the same.
    let bad_l = header(
        "L",
        "pragma fitsh 1.0.0\ncontract NotL {\n    function echo8(x: bytes) -> bytes { return x }\n}\n",
    );
    let err = err_of(
        &entry,
        &[header("B", B_HEADER), header("Q", Q_HEADER), bad_l],
    );
    assert!(err.contains("declares contract 'NotL'"), "{err}");
    assert!(err.contains("references it as 'L'"), "{err}");
}

// ---------------- library header shared by two blocks ----------------

/// One library header serves both blocks: each block's own `L.echo8`
/// calls resolve through its own table.
#[test]
fn library_header_serves_both_blocks() {
    let entry = two_blocks(
        "log('e', L.echo8(0x01))",
        "    function bcall(x: bytes) -> bytes { return L.echo8(x) }\n",
    );
    compile_with(&entry, &[header("B", B_HEADER), header("L", L_HEADER)])
        .unwrap_or_else(|e| panic!("{e}"));
}

/// And the shared header's reject rules fire in both blocks: unknown
/// function and wrong arity are reported for the block that calls it.
#[test]
fn library_checks_fire_in_both_blocks() {
    let unknown = "function 'nosuch' not found in library 'L'";
    let a_bad = two_blocks("L.nosuch(0x01)", B_FNS);
    let err = err_of(&a_bad, &[header("B", B_HEADER), header("L", L_HEADER)]);
    assert!(err.contains(unknown), "{err}");
    assert!(err.contains("multi.fitsh"), "{err}");

    let b_bad = two_blocks(
        "log('a', 1)",
        "    function bcall(x: bytes) -> bytes { L.nosuch(x) return x }\n",
    );
    let err = err_of(&b_bad, &[header("B", B_HEADER), header("L", L_HEADER)]);
    assert!(err.contains(unknown), "{err}");

    let arity = "declares 2 parameter(s) but is called with 1";
    let a_arity = two_blocks("log('c', L.combine(1))", B_FNS);
    let err = err_of(&a_arity, &[header("B", B_HEADER), header("L", L_HEADER)]);
    assert!(err.contains(arity), "{err}");

    let b_arity = two_blocks(
        "log('a', 1)",
        "    function bcall(x: bytes) -> bytes { log('c', L.combine(1)) return x }\n",
    );
    let err = err_of(&b_arity, &[header("B", B_HEADER), header("L", L_HEADER)]);
    assert!(err.contains(arity), "{err}");
}
