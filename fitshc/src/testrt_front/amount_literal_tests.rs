// =====================================================================
// T11: tight-form `Int':'Int` amount literal — fitsh-side behavior. The
// tokenizer desugars the colon-hugging spelling to a zhu integer literal
// (u64/u128 landing) via the field::Amount authority, so the declaration
// slots here receive `IntegerWithSuffix` tokens and the function bodies
// compile plain integer literals. Spaced forms keep the legacy triple
// path byte-for-byte; illegal unit / sub-zhu precision / >u128 zhu are
// directed tokenize-time errors quoting the source text.
// =====================================================================

// GP-B1 T2 retirement note: the three balance-slot amount tests
// (tight == original spelling value+encoding, spaced legacy triple,
// directed unit/precision/overflow errors) rode the prelude `balance`
// production, which retired — with the declaration area now binding-
// only, the tight form's parity evidence lives in the vm tokenizer
// tests (`vm/src/lang/test.rs` amount_literal_t) and the history of
// GP-T11CORE. The body-position byte-equality pin below survives:
// function bodies are the only amount-literal surface left.

/// Function-body position, end to end through the unit compiler: the
/// tight form compiles byte-identically to the desugared spelling —
/// no new container or bytecode shape (VM zero-change face).
#[test]
fn body_tight_amount_compiles_like_the_desugared_spelling() {
    fn entry_code(src: &str) -> Vec<u8> {
        let (contract, ..) = vm::fitshc::compiler::compile(src).unwrap();
        let sto = contract.into_sto();
        sto.userfuncs
            .iter()
            .find(|f| f.sign.0 == vm::calc_func_sign("entry"))
            .unwrap_or_else(|| panic!("missing entry in\n{src}"))
            .code_stuff
            .data
            .to_vec()
    }
    let tight = entry_code(
        "pragma fitsh 1.0.0\ncontract A {\n    function entry() -> u128 {\n        return 100:248\n    }\n}\n",
    );
    let spelling = entry_code(
        "pragma fitsh 1.0.0\ncontract A {\n    function entry() -> u128 {\n        return 10000000000u64\n    }\n}\n",
    );
    assert_eq!(tight, spelling, "tight form must compile to the same bytes");
    // const slot: the single-token literal takes the desugared form too
    let with_const = entry_code(
        "pragma fitsh 1.0.0\ncontract A {\n    const FEE = 1:240\n    function entry() -> u128 {\n        return FEE\n    }\n}\n",
    );
    let const_spelling = entry_code(
        "pragma fitsh 1.0.0\ncontract A {\n    const FEE = 1u64\n    function entry() -> u128 {\n        return FEE\n    }\n}\n",
    );
    assert_eq!(
        with_const, const_spelling,
        "const tight form == const zhu spelling"
    );
}
