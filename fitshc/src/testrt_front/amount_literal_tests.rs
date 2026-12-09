//! Amount-literal unit-face pins (fitsh-side behavior; the test frontend
//! consumes the bytes literals these compile to — see the banner below).

// =====================================================================
// C4: amount unit faces — fitsh-side behavior. `<mantissa><unit>`
// (lowercase hac/mei = 248, zhu = 240, shuo = 232, ai = 224, miao =
// 216) and `<mantissa>h<N>` (N 0-255) emit a BYTES literal carrying the
// canonical `field::Amount` encoding (the `unit_to_hac` shape), so the
// declaration slots here receive `Bytes` tokens and the function bodies
// compile plain bytes literals. The pinning law: an amount literal and
// the equal-valued hex bytes literal of the canonical encoding compile
// BYTE-IDENTICALLY. The tight `Int':'Int` spelling is retired with a
// directed error naming the new spellings.
// =====================================================================

/// Function-body position, end to end through the unit compiler: the
/// amount literal compiles byte-identically to the hex bytes literal of
/// the same canonical Amount encoding — the literal IS a bytes literal,
/// no new container or bytecode shape.
#[test]
fn amount_literal_compiles_like_equivalent_hex_bytes_literal() {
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
    // (unit-suffix face, exponent face, hex bytes of the same encoding)
    for (lit, hexlit) in [
        ("100hac", "0xfa0101"), // 100 HAC = 1 × 10^250
        ("100mei", "0xfa0101"), // hac/mei share exponent 248
        ("1zhu", "0xf00101"),   // 1 zhu = 1:240
        ("1shuo", "0xe80101"),  // 1:232
        ("1ai", "0xe00101"),    // 1:224
        ("1miao", "0xd80101"),  // 1:216
        ("0hac", "0x0000"),     // zero collapses to the canonical 0:0
        ("5h248", "0xf80105"),  // exponent face
        ("1h240", "0xf00101"),  // exponent face == zhu face
    ] {
        let lit_src = format!(
            "pragma fitsh 1.0.0\ncontract A {{\n    function entry() -> bytes {{\n        return {lit}\n    }}\n}}\n"
        );
        let hex_src = format!(
            "pragma fitsh 1.0.0\ncontract A {{\n    function entry() -> bytes {{\n        return {hexlit}\n    }}\n}}\n"
        );
        assert_eq!(
            entry_code(&lit_src),
            entry_code(&hex_src),
            "{lit} must compile byte-identically to {hexlit}"
        );
    }
    // const slot: the single-token literal takes the same bytes face
    let with_const = entry_code(
        "pragma fitsh 1.0.0\ncontract A {\n    const FEE = 1hac\n    function entry() -> bytes {\n        return FEE\n    }\n}\n",
    );
    let const_spelling = entry_code(
        "pragma fitsh 1.0.0\ncontract A {\n    const FEE = 0xf80101\n    function entry() -> bytes {\n        return FEE\n    }\n}\n",
    );
    assert_eq!(
        with_const, const_spelling,
        "const amount literal == const hex bytes spelling"
    );
}

/// The retired tight `Int':'Int` spelling answers the directed compile
/// error with the new spellings, at tokenize time through the unit
/// compiler too.
#[test]
fn tight_colon_amount_is_a_directed_retirement_error() {
    let err = match vm::fitshc::compiler::compile(
        "pragma fitsh 1.0.0\ncontract A {\n    function entry() -> u128 {\n        return 100:248\n    }\n}\n",
    ) {
        Ok(_) => panic!("tight colon amount is retired"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("amount literal '100:248' is retired"), "{err}");
    assert!(err.contains("100hac"), "{err}");
    assert!(err.contains("100h248"), "{err}");
}
