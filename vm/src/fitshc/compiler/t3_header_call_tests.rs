//! T3: cross-contract call checks against sibling `<Name>.fitsh` header
//! files — parsing, reject rules and every call-target behavior (positive
//! and negative), through the same entry the CLI uses.
use super::*;
use crate::fitshc::ExternalHeader;

/// Readable CONTRACT-type addresses for `inherit` / `library` lines
/// (distinct ones: the parser rejects duplicate inherit addresses).
const CADDR: &str = "Qo9NqVzymnbkpEw2SwxEtmXbwrMYhbis9";
const CADDR2: &str = "QRw55if6eNVXspcHiAsRuR9isuk2SmcTg";

fn header(name: &str, text: &str) -> ExternalHeader {
    ExternalHeader {
        name: name.to_string(),
        file: format!("{name}.fitsh"),
        text: text.to_string(),
    }
}

pub(super) fn t3_addrs() -> Vec<(String, field::Address)> {
    let a = field::Address::from_readable(CADDR).expect("CADDR");
    let b = field::Address::from_readable(CADDR2).expect("CADDR2");
    ["P", "L", "B", "X", "M"]
        .into_iter()
        .map(|n| (n.to_string(), a))
        .chain(std::iter::once(("Q".to_string(), b)))
        .collect()
}

fn compile_with(entry: &str, headers: &[ExternalHeader]) -> Ret<(FitshCompileOutput, Vec<String>)> {
    compile_with_rv64im_flavor_at_opts(
        Some("c.fitsh"),
        entry,
        &[],
        &[],
        headers,
        false,
        &t3_addrs(),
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

fn warn_of(entry: &str, headers: &[ExternalHeader]) -> Vec<String> {
    match compile_with(entry, headers) {
        Ok((_, w)) => w,
        Err(e) => panic!("expected success, got: {e}\n{entry}"),
    }
}

/// A parent with typed, untyped and `()` functions plus an rv64im kernel.
const PARENT: &str = r#"pragma fitsh 1.0.0
contract P {
    function balance(a: u64) -> u64 { return a }
    function setfee(a: u64, b: u64) { }
    function touch(x) { }
    function ping() { }
}
"#;

/// A library header that also (legally) references another library.
const LIB: &str = r#"pragma fitsh 1.0.0
contract L {
    function echo8(x: bytes) -> bytes { return x }
    function combine(a: u64, b: u64) -> bytes { return 0x }
}
"#;

fn entry_with(body: &str) -> String {
    format!(
        "pragma fitsh 1.0.0\ncontract C {{\n    inherit [P]\n    library [L]\n    function external run(x: bytes) -> bytes {{\n        {body}\n        return x\n    }}\n}}\n"
    )
}

fn headers() -> Vec<ExternalHeader> {
    vec![header("P", PARENT), header("L", LIB)]
}

// ---------------- parsing / reject rules ----------------

#[test]
fn header_contract_name_must_match_reference() {
    let bad = header("P", LIB); // declares contract L, referenced as P
    let err = err_of(&entry_with("self.ping()"), &[bad]);
    assert!(err.contains("declares contract 'L'"), "{err}");
    assert!(err.contains("references it as 'P'"), "{err}");
}

#[test]
fn header_must_not_declare_inherit() {
    let bad = header(
        "P",
        &format!(
            "pragma fitsh 1.0.0\ncontract P {{\n    inherit [Q]\n    function ping() {{ }}\n}}"
        ),
    );
    let err = err_of(&entry_with("super.ping()"), &[bad]);
    assert!(err.contains("must not declare inherit"), "{err}");
    assert!(err.contains("P.fitsh:3:"), "{err}");
}

#[test]
fn header_cycle_is_rejected_with_the_cycle_path() {
    // L's header references library P, P's header references library L.
    let p = header(
        "P",
        &format!(
            "pragma fitsh 1.0.0\ncontract P {{\n    library [L]\n    function ping() {{ }}\n}}"
        ),
    );
    let l = header(
        "L",
        &format!(
            "pragma fitsh 1.0.0\ncontract L {{\n    library [P]\n    function echo8(x: bytes) -> bytes {{ return x }}\n}}"
        ),
    );
    let err = err_of(&entry_with("L.echo8(0x01)"), &[p, l]);
    assert!(err.contains("header files form a cycle"), "{err}");
    assert!(
        err.contains("L -> P -> L") || err.contains("P -> L -> P"),
        "{err}"
    );
}

#[test]
fn header_reference_without_header_file_is_not_a_cycle() {
    // P references library X, but X has no header loaded: no edge, no
    // cycle, and everything still compiles.
    let p = header(
        "P",
        &format!(
            "pragma fitsh 1.0.0\ncontract P {{\n    library [X]\n    function ping() {{ }}\n}}"
        ),
    );
    let l = header("L", LIB);
    compile_with(&entry_with("super.ping()"), &[p, l]).expect("compiles");
}

// ---------------- call targets: positive ----------------

#[test]
fn every_target_on_existing_functions_compiles() {
    for body in [
        "super.balance(1)",
        "super.setfee(1, 2)",
        "super.touch(x)",
        "this.balance(3)",
        "upper.balance(4)",
        "L.echo8(0x01)",
        "L:echo8(0x02)",
        "L::combine(1, 2)",
    ] {
        compile_with(&entry_with(body), &headers()).unwrap_or_else(|e| panic!("{body}: {e}"));
    }
}

/// A reference whose sibling header does not exist compiles exactly as
/// before — no signatures, no checks for that target.
#[test]
fn missing_header_compiles_as_before() {
    let entry = format!(
        "pragma fitsh 1.0.0\ncontract C {{\n    inherit [P]\n    library [L]\n    function external run(x: bytes) -> bytes {{\n        return super.anything_at_all(x)\n    }}\n}}\n"
    );
    compile_with(&entry, &[]).expect("headerless references are skipped");
}

/// rv64im kernels are own functions: `self::<kernel>` must resolve.
#[test]
fn rv64im_kernel_is_callable_through_self() {
    let entry = "pragma fitsh 1.0.0\ncontract D {\n    function rv64im hash(data: bytes) -> bytes { return data }\n    function external run(x: bytes) -> bytes { return self::hash(x) }\n}\n";
    crate::fitshc::compile(entry).expect("self::hash resolves");
    // and by dot form too
    let entry2 = "pragma fitsh 1.0.0\ncontract D {\n    function rv64im hash(data: bytes) -> bytes { return data }\n    function external run(x: bytes) -> bytes { return self.hash(x) }\n}\n";
    crate::fitshc::compile(entry2).expect("self.hash resolves");
}

// ---------------- call targets: negative ----------------

#[test]
fn self_unknown_function_is_an_error() {
    let err = err_of(&entry_with("self.nosuch(1)"), &headers());
    assert!(
        err.contains("function 'nosuch' not found in this contract"),
        "{err}"
    );
    assert!(err.contains("self.nosuch"), "{err}");
}

#[test]
fn super_without_parents_is_an_error_outright() {
    let entry = "pragma fitsh 1.0.0\ncontract C {\n    function external run(x: bytes) -> bytes { return super.ping() }\n}\n";
    let err = err_of(entry, &[]);
    assert!(
        err.contains("super.ping() but the contract declares no parent"),
        "{err}"
    );
}

#[test]
fn super_unknown_function_is_an_error() {
    let err = err_of(&entry_with("super.nosuch()"), &headers());
    assert!(
        err.contains("function 'nosuch' not found in parent contracts (P)"),
        "{err}"
    );
}

#[test]
fn this_and_upper_unknown_function_is_an_error() {
    for body in ["this.nosuch(1)", "upper.nosuch(1)"] {
        let err = err_of(&entry_with(body), &headers());
        assert!(
            err.contains("function 'nosuch' not found in this contract or its parent"),
            "{body}: {err}"
        );
    }
}

#[test]
fn lib_unknown_function_is_an_error() {
    let err = err_of(&entry_with("L.nosuch(1)"), &headers());
    assert!(
        err.contains("function 'nosuch' not found in library 'L'"),
        "{err}"
    );
    assert!(err.contains("L.fitsh"), "{err}");
}

// ---------------- argument-count rules ----------------

#[test]
fn typed_two_params_wrong_count_is_an_error() {
    let err = err_of(&entry_with("super.setfee(1)"), &headers());
    assert!(
        err.contains("declares 2 parameter(s) but is called with 1"),
        "{err}"
    );
    let err = err_of(&entry_with("L.combine(1)"), &headers());
    assert!(
        err.contains("declares 2 parameter(s) but is called with 1"),
        "{err}"
    );
}

#[test]
fn untyped_multi_params_wrong_count_is_an_error() {
    // `touch(x)` declares one untyped parameter: not checked (any data).
    compile_with(&entry_with("super.touch(x, x)"), &headers())
        .expect("single untyped parameter accepts any call data");
    // two untyped parameters constrain the count — build one on the spot
    let parent2 = header(
        "P",
        "pragma fitsh 1.0.0\ncontract P {\n    function pair(a, b) { }\n}\n",
    );
    let err = err_of(&entry_with("super.pair(x)"), &[parent2]);
    assert!(
        err.contains("declares 2 parameter(s) but is called with 1"),
        "{err}"
    );
}

#[test]
fn zero_param_function_called_with_args_warns() {
    let warnings = warn_of(&entry_with("super.ping(1)"), &headers());
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("'ping' is declared '()' but called with 1")),
        "{warnings:?}"
    );
    // A correct library call with the declared count stays warning-free.
    let warnings = warn_of(&entry_with("L.echo8(0x01)"), &headers());
    assert!(
        !warnings.iter().any(|w| w.contains("is declared '()'")),
        "{warnings:?}"
    );
}

#[test]
fn zero_param_on_library_warns_too() {
    let lib2 = header(
        "L",
        "pragma fitsh 1.0.0\ncontract L {\n    function ping() { }\n}\n",
    );
    let warnings = warn_of(&entry_with("L.ping(0x01)"), &[lib2]);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("'ping' is declared '()' but called with 1")),
        "{warnings:?}"
    );
}

#[test]
fn own_contract_arity_is_checked_too() {
    let entry = "pragma fitsh 1.0.0\ncontract C {\n    function helper(a: u64, b: u64) -> u64 { return a }\n    function external run(x: bytes) -> bytes { return self.helper(1) as bytes }\n}\n";
    let err = err_of(entry, &[]);
    assert!(
        err.contains("declares 2 parameter(s) but is called with 1"),
        "{err}"
    );
}

// ---------------- same-name parents ----------------

#[test]
fn same_name_in_two_parents_warns_once() {
    let p1 = header("P", PARENT);
    let p2 = header(
        "Q",
        "pragma fitsh 1.0.0\ncontract Q {\n    function balance(z: u32) -> u32 { return z }\n}\n",
    );
    let entry = format!(
        "pragma fitsh 1.0.0\ncontract C {{\n    inherit [P, Q]\n    function external run(x: bytes) -> bytes {{\n        return super.balance(1) as bytes\n    }}\n}}\n"
    );
    let (_, warnings) = compile_with(&entry, &[p1, p2]).expect("compiles with a warning");
    assert!(
        warnings.iter().any(
            |w| w.contains("'balance' is declared in more than one direct parent")
                && w.contains("P and Q")
        ),
        "{warnings:?}"
    );
}

/// A parent of a parent is nobody's business: the header must not declare
/// inherit (covered above), and the check set never extends beyond the
/// direct references.
#[test]
fn only_direct_parents_are_consulted() {
    let err = err_of(&entry_with("super.echo8(0x01)"), &headers());
    // P does not declare echo8 (it belongs to the direct library L only)
    assert!(err.contains("not found in parent contracts"), "{err}");
}
