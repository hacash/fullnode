//! K3/K6 keyword-retirement byte stability (plan §7.3 / §7.3.1): the compiled
//! artifacts of keyword-named functions/variables/libs are IDENTICAL whether
//! the name is spelled as a plain identifier (the pre-§7.3 corpus spelling,
//! compiled by the pre-upgrade compiler and recorded here as constants) or as
//! a backtick raw identifier (the §7.3.1 escape). ABI invariant: the selector
//! is computed from the name TEXT; the backticks never reach the IR, the
//! wire or any metadata.
//!
//! The `OLD_*` constants below were captured by compiling the plain-spelling
//! corpus with the PRE-upgrade compiler (worktree base 5eb6e204) — the
//! characterization baseline. Each test compiles the ESCAPED corpus with the
//! current compiler and asserts selector+code byte equality.

#![cfg(test)]

use crate::Token::*;
use crate::rt::calc_func_sign;

fn compile_contract(src: &str) -> crate::contract::ContractSto {
    crate::fitshc::compile(src)
        .unwrap_or_else(|e| panic!("corpus must compile: {e}\n---\n{src}"))
        .0
        .into_sto()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// selector + code bytes of the named function, from a compiled sto.
fn artifact_of(sto: &crate::contract::ContractSto, name: &str) -> String {
    let sign = calc_func_sign(name);
    let f = sto
        .userfuncs
        .iter()
        .find(|f| f.sign.0 == sign)
        .unwrap_or_else(|| panic!("missing function {name}"));
    format!("{}:{}", hex(&f.sign.0), hex(&f.code_stuff.data))
}

/// K6 exact case: ``function `release`(n: u64)`` must produce the byte-exact
/// artifact the pre-upgrade compiler produced for `function release(n: u64)`
/// — selector `a51ec379` and the same code blob — including the caller's
/// `self.`release`(1)` selector bytes.
#[test]
fn k6_escaped_release_function_matches_the_old_compiler_bytes() {
    const OLD_RELEASE: &str = "a51ec379:7f01447c0080ee";
    const OLD_CALLER: &str = "f2958954:422519a51ec379ee";
    let src = "pragma fitsh 1.0.0\ncontract C {\n    function `release`(n: u64) -> u64 { return n }\n    function go() -> u64 { return self.`release`(1) }\n}\n";
    let sto = compile_contract(src);
    assert_eq!(artifact_of(&sto, "release"), OLD_RELEASE);
    assert_eq!(artifact_of(&sto, "go"), OLD_CALLER);
}

/// K3: a `var `ref`` local keeps the pre-upgrade `var ref` bytes.
#[test]
fn k3_escaped_var_ref_matches_the_old_compiler_bytes() {
    const OLD_GO: &str = "f2958954:7f014220077c0080ee";
    let src = "pragma fitsh 1.0.0\ncontract C {\n    function go() -> u64 {\n        var `ref` = 7\n        return `ref`\n    }\n}\n";
    let sto = compile_contract(src);
    assert_eq!(artifact_of(&sto, "go"), OLD_GO);
}

/// K3: every §7.3-upgraded word, escaped as a local variable name, compiles
/// byte-identically to the pre-upgrade plain-identifier spelling. (`inner`
/// was already a hard keyword pre-§7.3 — `var inner` never compiled, so it
/// has no baseline; its escape path is covered by the K5 tests.)
#[test]
fn k3_escaped_keyword_locals_match_the_old_compiler_bytes() {
    const OLD_GO: &str = "f2958954:7f0842257c00267c01277c0220047c0320057c0420067c0520077c0620097c078081b082b083b07b04b07b05b07b06b07b07b0ee";
    let src = "pragma fitsh 1.0.0\ncontract C {\n    function go() -> u64 {\n        var `debug` = 1\n        var `release` = 2\n        var `account` = 3\n        var `inline` = 4\n        var `define` = 5\n        var `macro` = 6\n        var `rv64im` = 7\n        var `ref` = 9\n        return `debug` + `release` + `account` + `inline` + `define` + `macro` + `rv64im` + `ref`\n    }\n}\n";
    let sto = compile_contract(src);
    assert_eq!(artifact_of(&sto, "go"), OLD_GO);
}

/// K3: functions NAMED `account` / `inline` (plain-identifier names the old
/// grammar accepted) keep their selectors and bytes when escaped — including
/// the `self.`name`(..)` call selectors.
#[test]
fn k3_escaped_keyword_named_functions_match_the_old_compiler_bytes() {
    const OLD_ACCOUNT: &str = "15eb9418:7f01447c0080ee";
    const OLD_INLINE: &str = "3b594744:7f01447c0080ee";
    const OLD_GO: &str = "f2958954:42251915eb941826193b594744b0ee";
    let src = "pragma fitsh 1.0.0\ncontract C {\n    function `account`(n: u64) -> u64 { return n }\n    function `inline`(n: u64) -> u64 { return n }\n    function go() -> u64 { return self.`account`(1) + self.`inline`(2) }\n}\n";
    let sto = compile_contract(src);
    assert_eq!(artifact_of(&sto, "account"), OLD_ACCOUNT);
    assert_eq!(artifact_of(&sto, "inline"), OLD_INLINE);
    assert_eq!(artifact_of(&sto, "go"), OLD_GO);
}

/// K3: a lib binding named `release` (``library [`release`]``) keeps its
/// call-site selector bytes (`release:sel(9)`).
#[test]
fn k3_escaped_lib_binding_keeps_the_call_bytes() {
    const OLD_GO: &str = "f2958954:42200915006ed4fac0ee";
    let mut bytes = [0u8; field::Address::SIZE];
    bytes[0] = field::Address::VERSION_CONTRACT;
    bytes[1] = 0x5a;
    let addr = field::Address::from(bytes);
    let src = "pragma fitsh 1.0.0\ncontract C {\n    library [`release`]\n    function go() -> u64 { return `release`:sel(9) }\n}\n";
    let sto = crate::fitshc::compile_with_names(src, &[("release".to_string(), addr)])
        .unwrap_or_else(|e| panic!("corpus must compile: {e}"))
        .0
        .into_sto();
    assert_eq!(artifact_of(&sto, "go"), OLD_GO);
}

/// Same-compiler identity: the escaped and — where still legal — plain
/// spellings of a NON-keyword raw identifier agree byte for byte (the raw
/// form never changes codegen).
#[test]
fn raw_identifier_plain_spelling_bytes_agree() {
    let plain = "pragma fitsh 1.0.0\ncontract C {\n    function plain_name(n: u64) -> u64 { var loc = n return loc }\n}\n";
    let raw = "pragma fitsh 1.0.0\ncontract C {\n    function `plain_name`(n: u64) -> u64 { var `loc` = n return `loc` }\n}\n";
    let a = artifact_of(&compile_contract(plain), "plain_name");
    let b = artifact_of(&compile_contract(raw), "plain_name");
    assert_eq!(a, b);
}
