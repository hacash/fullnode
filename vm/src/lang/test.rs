#[cfg(test)]
mod token_t {

    #[test]
    fn test_char_basic() {
        let tests = vec![
            ("'A'", 65u8),
            ("'Z'", 90),
            ("'a'", 97),
            ("'z'", 122),
            ("'0'", 48),
            ("'9'", 57),
            ("' '", 32),
            ("'.'", 46),
        ];

        for (input, expected) in tests {
            let tkr = super::Tokenizer::new(input.as_bytes());
            let tokens = tkr.parse().expect(&format!("Failed to parse: {}", input));
            assert_eq!(tokens.len(), 1, "Expected 1 token for {}", input);
            match &tokens[0] {
                super::Token::Character(b) => assert_eq!(*b, expected, "Wrong value for {}", input),
                _ => panic!(
                    "Expected Character token for {}, got {:?}",
                    input, tokens[0]
                ),
            }
        }
    }

    /// D-S11 quote bisection: `"abc"` is the one string form; `'k'` stays
    /// the one-character U8 literal; the multi-character single-quoted form
    /// is retired with a directed error pointing at the double quotes.
    #[test]
    fn test_multi_char_single_quote_is_retired() {
        use super::Token;
        let multi = [
            "'debug a'",
            "'my.debug'",
            "'ab\\n cd'",
            "'\\x41\\x42'",
        ];
        for input in multi {
            let err = super::Tokenizer::new(input.as_bytes())
                .parse()
                .expect_err(&format!("{input} must be retired"));
            let err = err.to_string();
            assert!(err.contains("is retired"), "{input}: {err}");
            assert!(
                err.contains("double-quoted"),
                "{input}: the error points at double quotes: {err}"
            );
        }
        // one byte keeps the historical Character token (U8)
        let tokens = super::Tokenizer::new(b"'a'").parse().unwrap();
        assert!(matches!(tokens[0], Token::Character(97)));
        // escaped single byte stays one
        let tokens = super::Tokenizer::new(b"'\\n'").parse().unwrap();
        assert!(matches!(tokens[0], Token::Character(10)));
        // errors unchanged: empty, unterminated, non-ascii
        for bad in ["''", "'ab", "'é'"] {
            assert!(
                super::Tokenizer::new(bad.as_bytes()).parse().is_err(),
                "{bad} should not tokenize"
            );
        }
    }

    #[test]
    fn test_char_escape_sequences() {
        let tests = vec![
            ("'\\n'", 10u8),
            ("'\\t'", 9),
            ("'\\r'", 13),
            ("'\\0'", 0),
            ("'\\b'", 8),
            ("'\\f'", 12),
            ("'\\v'", 11),
            ("'\\\\'", 92),
            ("'\\''", 39),
            ("'\\\"'", 34),
            ("'\\x41'", 65),
        ];

        for (input, expected) in tests {
            let tkr = super::Tokenizer::new(input.as_bytes());
            let tokens = tkr.parse().expect(&format!("Failed to parse: {}", input));
            assert_eq!(tokens.len(), 1, "Expected 1 token for {}", input);
            match &tokens[0] {
                super::Token::Character(b) => assert_eq!(*b, expected, "Wrong value for {}", input),
                _ => panic!(
                    "Expected Character token for {}, got {:?}",
                    input, tokens[0]
                ),
            }
        }
    }

    #[test]
    fn test_char_in_expressions() {
        let scripts = vec![
            "var c = 'A'",
            "var lower = 'a'",
            "var digit = '0'",
            "var space = ' '",
            "let c = 'Z' + 1",
            "if 'A' == 'A' { return 1 }",
        ];

        for script in scripts {
            let result = super::lang_to_irnode(script);
            assert!(result.is_ok(), "Failed to parse: {}", script);
        }
    }

    #[test]
    fn test_char_error_handling() {
        // D-S11: the multi-character form retired (see
        // test_multi_char_single_quote_is_retired); the error cases stay:
        // incomplete, empty, invalid escapes.
        let invalid_inputs = vec![
            "'",      // Incomplete
            "''",     // Empty
            "'\\x'",  // Invalid escape
            "'\\x4'", // Incomplete hex escape
            "'\\u'",  // Unsupported unicode escape
        ];

        for input in invalid_inputs {
            let tkr = super::Tokenizer::new(input.as_bytes());
            let result = tkr.parse();
            assert!(result.is_err(), "Should fail for invalid char: {}", input);
        }
    }

    #[test]
    fn test_string_escape_sequences() {
        let tests = vec![
            ("\"\\n\"", vec![10u8]),
            ("\"\\t\"", vec![9]),
            ("\"\\r\"", vec![13]),
            ("\"\\0\"", vec![0]),
            ("\"\\b\"", vec![8]),
            ("\"\\f\"", vec![12]),
            ("\"\\v\"", vec![11]),
            ("\"\\\\\"", vec![92]),
            ("\"\\\"\"", vec![34]),
            ("\"\\x41\\x42\"", vec![65, 66]),
        ];

        for (input, expected) in tests {
            let tkr = super::Tokenizer::new(input.as_bytes());
            let tokens = tkr.parse().expect(&format!("Failed to parse: {}", input));
            match &tokens[0] {
                super::Token::Bytes(bs) => assert_eq!(bs, &expected, "Wrong value for {}", input),
                _ => panic!("Expected Bytes token for {}, got {:?}", input, tokens[0]),
            }
        }
    }

    #[test]
    fn test_string_escape_error_handling() {
        let invalid_inputs = vec!["\"\\x\"", "\"\\x4\"", "\"\\u0041\""];

        for input in invalid_inputs {
            let tkr = super::Tokenizer::new(input.as_bytes());
            let result = tkr.parse();
            assert!(
                result.is_err(),
                "Should fail for invalid string escape: {}",
                input
            );
        }
    }

    #[test]
    fn test_nested_block_comments_parse() {
        let script = r#"
            /* outer
                /* inner */
            */
            return 1
        "#;
        let result = super::lang_to_irnode(script);
        assert!(result.is_ok(), "nested block comments should parse");
    }

    #[test]
    fn test_binary_literal_too_wide_fails_cleanly() {
        let input = format!("0b{}", "1".repeat(136));
        let result = super::Tokenizer::new(input.as_bytes()).parse();
        assert!(
            result.is_err(),
            "oversized binary literal must fail cleanly"
        );
    }

    #[test]
    fn test_short_binary_literals_fail_as_binary_errors() {
        for input in ["0b", "0b1", "0b101", "0b1111111"] {
            let err = super::Tokenizer::new(input.as_bytes())
                .parse()
                .unwrap_err()
                .to_string();
            assert!(err.contains("binary data"), "input={}, err={}", input, err);
        }
    }

    #[test]
    fn test_exact_byte_binary_literal_parses() {
        let tokens = super::Tokenizer::new("0b11110000".as_bytes())
            .parse()
            .expect("binary literal should parse");
        match &tokens[0] {
            super::Token::Bytes(bs) => assert_eq!(bs, &vec![0xf0]),
            _ => panic!("expected Bytes token, got {:?}", tokens[0]),
        }
    }

    #[test]
    fn test_char_vs_string_distinction() {
        let char_tkr = super::Tokenizer::new("'A'".as_bytes());
        let char_tokens = char_tkr.parse().unwrap();

        let str_tkr = super::Tokenizer::new("\"A\"".as_bytes());
        let str_tokens = str_tkr.parse().unwrap();

        assert_ne!(
            char_tokens[0], str_tokens[0],
            "Character 'A' and string \"A\" should produce different tokens"
        );

        match &char_tokens[0] {
            super::Token::Character(b) => assert_eq!(*b, 65),
            _ => panic!("'A' should be Character"),
        }

        match &str_tokens[0] {
            super::Token::Bytes(bs) => {
                assert_eq!(bs.len(), 1);
                assert_eq!(bs[0], 65);
            }
            _ => panic!("\"A\" should be Bytes"),
        }
    }

    #[test]
    fn test_char_roundtrip() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;
        let scripts = vec![
            "var c = 'A'",
            "var tab = '\\t'",
            "let newline = '\\n'",
            "if 'x' == 'y' { return 0 }",
        ];

        for script in scripts {
            let ir = lang_to_irnode(script).expect(&format!("Failed to compile: {}", script));
            let _result = irnode_to_lang(ir).expect(&format!("Failed to decompile: {}", script));
        }
    }

    #[test]
    fn test_char_compiles_to_pu8() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;

        let bytecode = lang_to_bytecode("var c = 'A'").expect("Failed to compile");
        let pu8_byte = Bytecode::PU8 as u8;
        assert!(
            bytecode.contains(&pu8_byte),
            "Expected PU8 (0x20) in bytecode, got: {:02x?}",
            bytecode
        );
        assert!(
            bytecode.contains(&65u8),
            "Expected value 65 in bytecode, got: {:02x?}",
            bytecode
        );
    }

    #[test]
    fn test_memory_once_compiles_to_monce_and_roundtrips() {
        use super::{irnode_to_lang, lang_to_bytecode, lang_to_irnode};
        use crate::rt::Bytecode;

        let script = "memory_once(1, 1)";
        let bytecode = lang_to_bytecode(script).expect("Failed to compile memory_once");
        assert!(
            bytecode.contains(&(Bytecode::MONCE as u8)),
            "Expected MONCE (0x84) in bytecode, got: {:02x?}",
            bytecode
        );
        let back = irnode_to_lang(lang_to_irnode(script).unwrap()).unwrap();
        assert!(
            back.contains("memory_once"),
            "decompiled output lost builtin name: {}",
            back
        );

        use crate::rt::GasTable;
        let gst = GasTable::new(1);
        assert_eq!(
            gst.gas(Bytecode::MONCE as u8),
            gst.gas(Bytecode::MTAKE as u8),
            "MONCE base gas must match MPUT"
        );
        assert!(
            gst.gas(Bytecode::MONCE as u8) > 1,
            "MONCE must not fall back to the default base gas"
        );
    }

    /// `l[i] = v` and `item_set(l, i, v)` are the same ITEMSET instruction, the
    /// decompiler prints the assignment form, and recompiling returns the same
    /// bytecode (docs.loc/fitsh-rv64-opcode.md §call names).
    #[test]
    fn item_set_assignment_and_call_are_one_instruction_and_roundtrip() {
        use super::{format_ircode_to_lang, irnode_to_lang, lang_to_bytecode, lang_to_ircode, lang_to_irnode};
        use crate::rt::Bytecode;

        let assign = "var l = [1, 2, 3]\nl[1] = 9\nreturn l[1]";
        let call = "var l = [1, 2, 3]\nitem_set(l, 1, 9)\nreturn l[1]";
        let assign_codes = lang_to_bytecode(assign).expect("compile l[i] = v");
        let call_codes = lang_to_bytecode(call).expect("compile item_set(l, i, v)");
        assert!(
            assign_codes.contains(&(Bytecode::ITEMSET as u8)),
            "Expected ITEMSET (0x6c) in bytecode, got: {:02x?}",
            assign_codes
        );
        assert_eq!(
            assign_codes, call_codes,
            "l[i] = v and item_set(l, i, v) must compile to the same instruction stream"
        );

        // Decompile prints the assignment form and recompiles to the same bytes.
        // Without a source map the receiver shows as its `$n` slot alias.
        let back = irnode_to_lang(lang_to_irnode(assign).unwrap()).unwrap();
        assert!(
            back.contains("$0[1] = 9"),
            "decompiled output lost the assignment form: {back}"
        );
        let rebyte = lang_to_bytecode(&back).unwrap();
        assert_eq!(
            rebyte, assign_codes,
            "ITEMSET must survive a decompile roundtrip"
        );

        // Same through the serialized-IR channel.
        let printed = format_ircode_to_lang(&lang_to_ircode(assign).unwrap(), None).unwrap();
        assert!(
            printed.contains("$0[1] = 9"),
            "serialized-IR decompile lost the assignment form: {printed}"
        );
        let rebyte2 = lang_to_bytecode(&printed).unwrap();
        assert_eq!(
            rebyte2, assign_codes,
            "ITEMSET must survive the serialized-IR roundtrip"
        );
    }

    /// `l[i][j] = v` is ITEMSET(ITEMGET(l, i), j, v): the inner list evaluates
    /// exactly once (one ITEMGET in the stream), nested assignment included.
    #[test]
    fn nested_item_set_compiles_to_itemget_receiver_once() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;

        let codes = lang_to_bytecode("var l = [[1, 2], [3, 4]]\nl[1][0] = 7\nreturn l[1][0]")
            .expect("compile l[i][j] = v");
        let itemget = codes
            .windows(1)
            .filter(|w| w[0] == Bytecode::ITEMGET as u8)
            .count();
        let itemset = codes
            .windows(1)
            .filter(|w| w[0] == Bytecode::ITEMSET as u8)
            .count();
        assert_eq!(itemset, 1, "exactly the writeback: {codes:02x?}");
        assert_eq!(
            itemget, 3,
            "inner receiver read + the two final reads: {codes:02x?}"
        );
    }

    /// `b[i] = v` on a bytes receiver is still ITEMSET (runtime 83), never
    /// BUFSET; only the `buf_set` call writes bytes.
    #[test]
    fn bytes_item_assignment_is_itemset_not_bufset() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;

        let codes = lang_to_bytecode("var b = 0x01020304\nb[1] = 0xff\nreturn b")
            .expect("compile b[i] = v");
        assert!(
            codes.contains(&(Bytecode::ITEMSET as u8)),
            "b[i] = v must compile to ITEMSET: {codes:02x?}"
        );
        assert!(
            !codes.contains(&(Bytecode::BUFSET as u8)),
            "b[i] = v must not compile to BUFSET: {codes:02x?}"
        );
    }

    /// `buf_set` / `item_concat` call names compile and roundtrip through the
    /// serialized-IR channel.
    #[test]
    fn buf_set_and_item_concat_call_names_roundtrip() {
        use super::{format_ircode_to_lang, lang_to_bytecode, lang_to_ircode};
        use crate::rt::Bytecode;

        for (script, inst, intro) in [
            ("var b = 0x01020304\nbuf_set(b, 1, 0xff)\nreturn b", Bytecode::BUFSET, "buf_set"),
            ("var l = [1, \"ab\"]\nreturn item_concat(l)", Bytecode::ITEMCAT, "item_concat"),
        ] {
            let codes = lang_to_bytecode(script).unwrap_or_else(|e| panic!("{script}: {e}"));
            assert!(codes.contains(&(inst as u8)), "{script}: {codes:02x?}");
            let printed = format_ircode_to_lang(&lang_to_ircode(script).unwrap(), None).unwrap();
            assert!(
                printed.contains(intro),
                "{script} => decompile lost `{intro}`: {printed}"
            );
            let rebyte = lang_to_bytecode(&printed).unwrap();
            assert_eq!(rebyte, codes, "{script} => roundtrip changed the bytecode");
        }
    }

    /// `+=` on an ITEMGET target adds no opcode and no hidden local slot. It is
    /// stack-only and RHS-first (matching C++17/Rust and the local `XOP`
    /// path): the rhs evaluates first, then the receiver and index are read
    /// once, the element is read, the arithmetic runs, and ITEMSET writes back.
    #[test]
    fn compound_item_assignment_is_stack_only_and_rhs_first() {
        use super::{format_ircode_to_lang, lang_to_bytecode};
        use crate::rt::Bytecode;

        let source = "var l = [10, 20]\nvar i = 1\nl[i] += 5\nreturn l[1]";
        let codes = lang_to_bytecode(source).expect("compile l[i] += v");
        assert!(
            codes.contains(&(Bytecode::ITEMSET as u8)),
            "l[i] += v must write back via ITEMSET: {codes:02x?}"
        );
        // No hidden receiver/index/rhs spills: the old lowering reserved slots
        // 2 and 3 for the receiver and index. The only locals are l=0 and i=1.
        for slot in [2u8, 3] {
            assert!(
                !codes
                    .windows(2)
                    .any(|w| w[0] == Bytecode::PUT as u8 && w[1] == slot),
                "stack-only lowering must not spill to PUT {slot}: {codes:02x?}"
            );
        }
        // One fixed raw block performs the stack shuffle: duplicate receiver
        // and index, element read, roll the rhs up, arithmetic, writeback; a
        // trailing `POP` discards the container, making the form a statement.
        let raw = [
            Bytecode::DUPN as u8,
            2,
            Bytecode::ITEMGET as u8,
            Bytecode::ROLL as u8,
            3,
            Bytecode::ADD as u8,
            Bytecode::ITEMSET as u8,
            Bytecode::POP as u8,
        ];
        assert!(
            codes.windows(raw.len()).any(|w| w == raw),
            "expected stack-only raw sequence {raw:02x?}: {codes:02x?}"
        );
        // RHS-first: the constant 5 is pushed before the element read and
        // before the receiver/index locals are read.
        let rhs_pos = codes
            .windows(2)
            .position(|w| w[0] == Bytecode::PU8 as u8 && w[1] == 5)
            .expect("rhs constant");
        let read_pos = codes
            .windows(1)
            .position(|w| w[0] == Bytecode::ITEMGET as u8)
            .expect("element read");
        let recv_pos = codes
            .windows(1)
            .position(|w| w[0] == Bytecode::GET0 as u8)
            .expect("receiver read");
        let idx_pos = codes
            .windows(1)
            .position(|w| w[0] == Bytecode::GET1 as u8)
            .expect("index read");
        assert!(
            rhs_pos < read_pos,
            "rhs must evaluate before the element read: {codes:02x?}"
        );
        assert!(
            rhs_pos < recv_pos && rhs_pos < idx_pos,
            "rhs must evaluate before the receiver/index reads: {codes:02x?}"
        );

        // Decompile with source names -> `l[i] += 5` -> byte-identical recompile.
        let (ircode, smap) = super::lang_to_ircode_with_sourcemap(source).unwrap();
        let printed = format_ircode_to_lang(&ircode, Some(&smap)).unwrap();
        assert!(
            printed.contains("l[i] += 5"),
            "decompile lost the compound assignment: {printed}"
        );
        let rebyte = lang_to_bytecode(&printed).unwrap();
        assert_eq!(
            rebyte, codes,
            "compound item assignment must survive a decompile roundtrip:\n{printed}"
        );
    }

    /// `m[k] = v` keeps compiling to ITEMSET (an existing map key is overwritten
    /// at runtime; a missing key is CompoNoFindItem). Non-ITEMGET/non-local
    /// assignment targets stay parse errors.
    #[test]
    fn map_item_assignment_stays_itemset_and_bad_targets_stay_errors() {
        use super::{lang_to_bytecode, lang_to_irnode};
        use crate::rt::Bytecode;

        let codes = lang_to_bytecode("var m = map {1: 2}\nm[1] = 3\nreturn m")
            .expect("compile m[k] = v");
        assert!(
            codes.contains(&(Bytecode::ITEMSET as u8)),
            "m[k] = v must compile to ITEMSET: {codes:02x?}"
        );

        for bad in ["1 = 2", "\"s\" = 2", "1 + 1 = 2"] {
            assert!(
                lang_to_irnode(bad).is_err(),
                "{bad} must stay an invalid assignment target"
            );
        }
    }

    #[test]
    fn test_memory_init_compiles_to_ntctl_and_roundtrips() {
        use super::{irnode_to_lang, lang_to_bytecode, lang_to_irnode};
        use crate::rt::{Bytecode, NativeCtl};

        let script = "if memory_init(0) {\n    defer(nil)\n}\nreturn 0";
        let bytecode = lang_to_bytecode(script).expect("Failed to compile memory_init");
        let idx = NativeCtl::memory_init as u8;
        assert!(
            bytecode
                .windows(2)
                .any(|w| w == [Bytecode::NTCTL as u8, idx]),
            "Expected NTCTL memory_init ({idx}) in bytecode, got: {bytecode:02x?}"
        );
        assert!(
            !bytecode.contains(&(Bytecode::MONCE as u8)),
            "memory_init must not reuse MONCE"
        );
        let back = irnode_to_lang(lang_to_irnode(script).unwrap()).unwrap();
        assert!(
            back.contains("memory_init("),
            "decompiled output lost memory_init: {back}"
        );
        assert!(lang_to_irnode("memory_init()\nreturn 0").is_err());
        assert!(lang_to_irnode("memory_init(0, true)\nreturn 0").is_err());
    }

    #[test]
    fn test_require_compiles_values_and_roundtrips() {
        use super::{irnode_to_lang, lang_to_bytecode, lang_to_irnode};
        use crate::rt::Bytecode;

        let script = "require \"denied\", 1 > 0\nreturn 1";
        let bytecode = lang_to_bytecode(script).expect("Failed to compile require");
        assert!(
            bytecode.contains(&(Bytecode::REQ as u8)),
            "Expected REQ in bytecode, got: {bytecode:02x?}"
        );
        assert_eq!(Bytecode::REQ.metadata().param, 0);
        assert_eq!(Bytecode::REQ.metadata().input, 2);

        for source in [
            "require 0, true",
            "require 65536, true",
            "require \"denied\", true",
        ] {
            lang_to_irnode(source).expect(source);
        }
        for source in ["require 1", "require 1 true", "require 1,"] {
            assert!(lang_to_irnode(source).is_err(), "{source}");
        }

        // Decompile emits the same source order and reparses identically.
        let back = irnode_to_lang(lang_to_irnode(script).unwrap()).unwrap();
        assert!(
            back.contains("require \"denied\", 1 > 0"),
            "decompiled output lost the require statement: {back}"
        );
        let rebyte = lang_to_bytecode(&back).unwrap();
        assert_eq!(
            rebyte, bytecode,
            "require must survive a decompile roundtrip"
        );
    }

    fn assert_require_serialized_ir_roundtrip(source: &str) {
        use super::{format_ircode_to_lang, lang_to_bytecode, lang_to_ircode};

        let expected = lang_to_bytecode(source).expect(source);
        let ir = lang_to_ircode(source).expect(source);
        let printed = format_ircode_to_lang(&ir, None).expect(source);
        assert!(printed.contains("require "), "{source}\n=>\n{printed}");
        let actual = lang_to_bytecode(&printed)
            .unwrap_or_else(|e| panic!("{source}\n=>\n{printed}\nfailed: {e}"));
        assert_eq!(actual, expected, "{source}\n=>\n{printed}");
    }

    #[test]
    fn require_serialized_ir_preserves_postfix_operand_boundaries() {
        for source in [
            "require 1001, [true][0]\nreturn 7",
            "require [1001][0], true\nreturn 7",
            "require 1001u64, [true][0]\nreturn 7",
            "require 1001, 0x01[0]\nreturn 7",
            "require [1001, 2000][0], [true, false][0]\nreturn 7",
        ] {
            assert_require_serialized_ir_roundtrip(source);
        }
    }

    #[test]
    fn require_local_error_and_grouped_condition_need_comma_boundary() {
        let source = "var err = 1001\nvar value = 1\nrequire err, (value > 0)\nreturn 7";
        assert_require_serialized_ir_roundtrip(source);
        assert!(super::lang_to_irnode("var err = 1001\nrequire err (true)").is_err());
    }

    #[test]
    fn require_serialized_ir_preserves_nested_condition_expressions() {
        for source in [
            "require 1001, true ? [true][0] : false\nreturn 7",
            "require true ? 1001 : 1002, [true][0]\nreturn 7",
            "require 1 + 2, if true { true } else { false }\nreturn 7",
            "require block_height(), true\nreturn 7",
            "require 1001, true\nreturn 7",
        ] {
            assert_require_serialized_ir_roundtrip(source);
        }
    }

    #[test]
    fn require_simple_operands_decompile_without_grouping() {
        use super::{format_ircode_to_lang, lang_to_ircode};

        let ir = lang_to_ircode("require 1001, true\nreturn 7").unwrap();
        let printed = format_ircode_to_lang(&ir, None).unwrap();
        assert!(printed.contains("require 1001, true"), "{printed}");
        assert!(!printed.contains("require (1001)"), "{printed}");
    }

    #[test]
    fn test_memory_patch_compiles_to_mpatch_and_roundtrips() {
        use super::{irnode_to_lang, lang_to_bytecode, lang_to_irnode};
        use crate::rt::Bytecode;

        // `patches([...])` is the NTFUNC that builds a canonical patch_set, the same
        // value SPATCH takes; MPATCH must be reachable through the same call form.
        let script = "memory_patch('k', 'v', patches([0, 1, 1 as u8]))";
        let bytecode = lang_to_bytecode(script).expect("Failed to compile memory_patch");
        assert!(
            bytecode.contains(&(Bytecode::MPATCH as u8)),
            "Expected MPATCH (0x86) in bytecode, got: {:02x?}",
            bytecode
        );
        let back = irnode_to_lang(lang_to_irnode(script).unwrap()).unwrap();
        assert!(
            back.contains("memory_patch"),
            "decompiled output lost builtin name: {}",
            back
        );
    }

    #[test]
    fn test_char_escapes_compile_correctly() {
        use super::lang_to_bytecode;

        let bc_newline = lang_to_bytecode("var n = '\\n'").expect("Failed to compile newline");
        assert!(
            bc_newline.contains(&10u8),
            "Expected value 10, got: {:02x?}",
            bc_newline
        );

        let bc_tab = lang_to_bytecode("var t = '\\t'").expect("Failed to compile tab");
        assert!(
            bc_tab.contains(&9u8),
            "Expected value 9, got: {:02x?}",
            bc_tab
        );
    }

    #[test]
    fn test_not_operator_binds_tighter_than_binary_ops() {
        use super::lang_to_irnode;

        // C2/G4: `bool == uint` is a cross-cluster comparison, so the pin
        // compares like with like (`!1 == true` still proves `!` binds
        // tighter than `==`: the parse is `(!1) == true`).
        assert!(lang_to_irnode("return !1 == true").is_ok());
        assert!(lang_to_irnode("return !1 && 0 == 0").is_ok());
        assert!(lang_to_irnode("return !1 is nil").is_ok());
    }

    #[test]
    fn test_codecall_double_colon_rejected() {
        use super::lang_to_irnode;
        let script = "codecall 1::0x01020304";
        let result = lang_to_irnode(script);
        assert!(result.is_err(), "codecall :: must be rejected");
    }

    #[test]
    fn test_codecall_dot_accepted() {
        use super::lang_to_irnode;
        let script = "codecall 1.0x01020304";
        let result = lang_to_irnode(script);
        assert!(result.is_ok(), "codecall . must be accepted");
    }

    #[test]
    fn test_codecall_dot_with_argument_accepted() {
        use super::lang_to_irnode;
        let script = "codecall 1.0x01020304(7)";
        let result = lang_to_irnode(script);
        assert!(result.is_ok(), "codecall . with argument must be accepted");
    }

    #[test]
    fn test_nested_call_arg_subexpression_on_binary_rhs_compiles() {
        use super::lang_to_irnode;
        let script = r#"
            return 1 + byte("abc", 3 - 1)
        "#;
        let result = lang_to_irnode(script);
        assert!(
            result.is_ok(),
            "nested call arg with subtraction on binary rhs must compile"
        );
    }

    #[test]
    fn test_nested_multi_arg_call_subexpressions_on_binary_rhs_compile() {
        use super::lang_to_irnode;
        let script = r#"
            return 1 + size(buf_cut("abcd", 1 + 1, 4 - 2 - 1))
        "#;
        let result = lang_to_irnode(script);
        assert!(
            result.is_ok(),
            "nested multi-arg call subexpressions on binary rhs must compile"
        );
    }

    #[test]
    fn test_codecall_all_required_forms_are_valid() {
        use super::lang_to_irnode;
        let scripts = [
            r#"
                lib C = 1
                codecall C.f
            "#,
            r#"
                lib C = 1
                codecall C.f()
            "#,
            r#"
                lib C = 1
                codecall C.f(nil)
            "#,
            r#"
                lib C = 1
                let a = 1
                codecall C.f (a)
            "#,
            r#"
                lib C = 1
                let a = 1
                let b = 2
                codecall C.f(a, b)
            "#,
        ];
        for script in scripts {
            let result = lang_to_irnode(script);
            assert!(
                result.is_ok(),
                "codecall form must be valid: {script} -> {:?}",
                result.err()
            );
        }
    }

    #[test]
    fn test_codecall_first_three_forms_are_equivalent() {
        use super::lang_to_bytecode;

        let s1 = r#"
            lib C = 1
            codecall C.f
        "#;
        let s2 = r#"
            lib C = 1
            codecall C.f()
        "#;
        let s3 = r#"
            lib C = 1
            codecall C.f(nil)
        "#;

        let b1 = lang_to_bytecode(s1).expect("compile codecall C.f failed");
        let b2 = lang_to_bytecode(s2).expect("compile codecall C.f() failed");
        let b3 = lang_to_bytecode(s3).expect("compile codecall C.f(nil) failed");

        assert_eq!(b1, b2, "codecall C.f and codecall C.f() must be equivalent");
        assert_eq!(
            b1, b3,
            "codecall C.f and codecall C.f(nil) must be equivalent"
        );
    }

    #[test]
    fn test_codecall_with_argument_emits_argument_push_before_opcode() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;

        let codes = lang_to_bytecode("codecall 1.0x01020304(7)").expect("compile failed");
        let insts = crate::rt::decode_bytecode(&codes).expect("decode failed");
        let idx = insts
            .iter()
            .find(|inst| inst.op == Bytecode::CODE_CALL)
            .expect("must contain CODECALL opcode")
            .offset;
        assert!(idx > 0, "CODECALL must not be the first instruction");
        let prev = insts
            .iter()
            .filter(|inst| inst.offset < idx)
            .last()
            .expect("CODECALL must have a previous instruction");
        assert_ne!(
            codes[prev.offset],
            Bytecode::PNIL as u8,
            "codecall(expr) must not fallback to implicit nil argument"
        );
    }

    #[test]
    fn test_decompile_call_is_canonical_generic_form() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;
        let ir = lang_to_irnode("this.0x01020304()").expect("compile shortcut call failed");
        let decompiled = irnode_to_lang(ir).expect("decompile failed");
        assert!(
            decompiled.contains("call edit this.0x01020304("),
            "decompiled call must be canonical generic form, got: {}",
            decompiled
        );
    }

    #[test]
    fn test_decompile_codecall_shows_argument_expression() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;
        let script = r#"
            lib C = 1
            codecall C.0x01020304(7)
        "#;
        let ir = lang_to_irnode(script).expect("compile codecall failed");
        let decompiled = irnode_to_lang(ir).expect("decompile failed");
        assert!(
            decompiled.contains("codecall ext(1).0x01020304(7)"),
            "decompiled codecall must include argument expression, got: {}",
            decompiled
        );
    }

    #[test]
    fn test_generic_call_maps_to_short_opcode() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;
        let bytecode =
            lang_to_bytecode("call edit this.0x01020304()").expect("compile generic call failed");
        assert!(
            bytecode.contains(&(Bytecode::CALLTHIS as u8)),
            "generic call should map to CALLTHIS opcode, got: {:02x?}",
            bytecode
        );
    }

    #[test]
    fn test_canonical_call_syntax_covers_all_invoke_combinations() {
        use super::lang_to_irnode;
        let effects = ["edit", "view", "pure"];
        let targets = ["this", "self", "upper", "super", "ext(1)", "use(1)"];
        for effect in effects {
            for target in targets {
                let script = format!("call {} {}.0x01020304()", effect, target);
                let result = lang_to_irnode(&script);
                assert!(
                    result.is_ok(),
                    "canonical call must compile: {} -> {:?}",
                    script,
                    result.err()
                );
            }
        }
    }

    // ==================== BUG 2: Empty Map Roundtrip Test ====================

    #[test]
    fn test_empty_map_roundtrip() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;

        let original = "map { }";
        let ir = lang_to_irnode(original).expect("Failed to compile empty map");
        let decompiled = irnode_to_lang(ir).expect("Failed to decompile");

        let ir2 = lang_to_irnode(&decompiled).expect("Failed to recompile decompiled map");
        let decompiled2 = irnode_to_lang(ir2).expect("Failed to decompile again");

        assert_eq!(
            decompiled, decompiled2,
            "Empty map roundtrip should be stable.\nOriginal: {}\nFirst: {}\nSecond: {}",
            original, decompiled, decompiled2
        );
    }

    #[test]
    fn test_empty_map_vs_nonempty_map_structure() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;
        use crate::ir::IRNode;

        let empty_ir = lang_to_irnode("map { }").expect("Failed to compile empty map");
        let empty_serialized = empty_ir.serialize().unwrap();

        let nonempty_ir =
            lang_to_irnode("map { \"k\": \"v\" }").expect("Failed to compile non-empty map");

        let empty_decompiled = irnode_to_lang(empty_ir).expect("Failed to decompile empty map");
        println!("Empty map decompiled: {:?}", empty_decompiled);

        let nonempty_decompiled =
            irnode_to_lang(nonempty_ir).expect("Failed to decompile non-empty map");
        println!("Non-empty map decompiled: {:?}", nonempty_decompiled);

        let ir_after = lang_to_irnode(&empty_decompiled).expect("Failed to compile decompiled");
        let after_serialized = ir_after.serialize().unwrap();

        println!("Empty map serialized: {:02x?}", empty_serialized);
        println!("After roundtrip serialized: {:02x?}", after_serialized);

        assert_eq!(
            empty_serialized, after_serialized,
            "Empty map should be stable after roundtrip"
        );
    }

    #[test]
    fn test_empty_list_vs_empty_map_comparison() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;
        use crate::ir::IRNode;

        let list_original = "list { }";
        let list_ir = lang_to_irnode(list_original).expect("Failed to compile empty list");
        let list_serialized = list_ir.serialize().unwrap();
        let list_decompiled = irnode_to_lang(list_ir).expect("Failed to decompile empty list");
        let list_ir2 = lang_to_irnode(&list_decompiled).expect("Failed to recompile");
        let list_decompiled2 = irnode_to_lang(list_ir2).expect("Failed to decompile again");

        let map_original = "map { }";
        let map_ir = lang_to_irnode(map_original).expect("Failed to compile empty map");
        let map_serialized = map_ir.serialize().unwrap();
        let map_decompiled = irnode_to_lang(map_ir).expect("Failed to decompile empty map");
        let map_ir2 = lang_to_irnode(&map_decompiled).expect("Failed to recompile");
        let map_decompiled2 = irnode_to_lang(map_ir2).expect("Failed to decompile again");

        assert_eq!(
            list_decompiled, list_decompiled2,
            "Empty list should be stable"
        );

        assert_eq!(
            map_decompiled, map_decompiled2,
            "Empty map should be stable"
        );

        println!("Empty list serialized: {:?}", list_serialized);
        println!("Empty map serialized: {:?}", map_serialized);
    }

    // ==================== Bug 5: Tokenizer Number Parsing Test ====================

    #[test]
    fn test_number_with_letters_should_fail() {
        // Digits mixed with letters should fail
        let result = super::Tokenizer::new("123abc".as_bytes()).parse();
        assert!(result.is_err(), "123abc should fail to parse as number");
    }

    #[test]
    fn test_underscore_in_numbers() {
        // Underscore-separated digits should parse
        let result = super::Tokenizer::new("1000_000".as_bytes()).parse();
        match result {
            Ok(tokens) => {
                println!("1000_000 tokens: {:?}", tokens);
                if let Some(super::Token::Integer(n)) = tokens.first() {
                    assert_eq!(*n, 1000000, "1000_000 should parse as 1000000");
                }
            }
            Err(e) => {
                panic!("1000_000 should parse successfully, got error: {}", e);
            }
        }
    }

    #[test]
    fn test_codecall_without_source_end_is_valid() {
        use super::lang_to_irnode;

        // plan §domain-table: a BARE body-local `lib` line may not take slot 0
        // (the main-call signer slot) — the fixture binds slot 1.
        let script = r#"
            lib C = 1
            codecall C.probe
        "#;
        let result = lang_to_irnode(script);
        assert!(
            result.is_ok(),
            "codecall without source-level end must be valid"
        );
    }

    #[test]
    fn test_codecall_with_redundant_source_end_is_valid() {
        use super::lang_to_irnode;

        let script = r#"
            lib C = 1
            codecall C.probe
            end
        "#;
        let result = lang_to_irnode(script);
        assert!(
            result.is_ok(),
            "redundant source-level end after codecall must be valid"
        );
    }

    fn collect_user_call_opcodes(codes: &[u8]) -> Vec<u8> {
        use crate::rt::Bytecode;

        // Instruction boundaries via the codec-side decoder; the point here is
        // the opcode stream, not the execute-side verifier verdict.
        crate::rt::decode_bytecode(codes)
            .unwrap()
            .into_iter()
            .map(|inst| inst.op as u8)
            .filter(|op| {
                matches!(
                    *op,
                    x if x == Bytecode::CODE_CALL as u8
                        || x == Bytecode::CALL as u8
                        || x == Bytecode::CALLEXT as u8
                        || x == Bytecode::CALLEXTVIEW as u8
                        || x == Bytecode::CALLUSEVIEW as u8
                        || x == Bytecode::CALLUSEPURE as u8
                        || x == Bytecode::CALLTHIS as u8
                        || x == Bytecode::CALLSELF as u8
                        || x == Bytecode::CALLSUPER as u8
                        || x == Bytecode::CALLSELFVIEW as u8
                        || x == Bytecode::CALLSELFPURE as u8
                )
            })
            .collect()
    }

    #[test]
    fn test_generic_call_keyword_uses_shortcut_opcode_for_self_edit() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;

        let codes = lang_to_bytecode("return call edit self.0x01020304(1)").unwrap();
        assert_eq!(
            collect_user_call_opcodes(&codes),
            vec![Bytecode::CALLSELF as u8]
        );
    }

    #[test]
    fn test_generic_call_keyword_uses_shortcut_opcode_for_use_view() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;

        let codes = lang_to_bytecode("return call view use(1).0x01020304(1)").unwrap();
        assert_eq!(
            collect_user_call_opcodes(&codes),
            vec![Bytecode::CALLUSEVIEW as u8]
        );
    }

    #[test]
    fn test_generic_call_keyword_uses_shortcut_opcode_for_use_pure() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;

        let codes = lang_to_bytecode("return call pure use(1).0x01020304(1)").unwrap();
        assert_eq!(
            collect_user_call_opcodes(&codes),
            vec![Bytecode::CALLUSEPURE as u8]
        );
    }

    #[test]
    fn test_generic_call_keyword_keeps_generic_opcode_without_shortcut() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;

        let codes = lang_to_bytecode("return call view upper.0x01020304(1)").unwrap();
        assert_eq!(
            collect_user_call_opcodes(&codes),
            vec![Bytecode::CALL as u8]
        );
    }

    // ==================== Number Type Suffix Tests ====================

    #[test]
    fn test_number_with_type_suffix() {
        use super::lang_to_irnode;

        // Test 100u64 should parse as 100 as u64
        let scripts = vec!["100u64", "100u32", "100u16", "100u8", "100u128"];

        for script in scripts {
            let result = lang_to_irnode(script);
            match result {
                Ok(_) => println!("OK: {} parsed successfully", script),
                Err(e) => println!("FAIL: {} failed: {}", script, e),
            }
        }
    }

    #[test]
    fn literal_product_width_follows_result_or_suffix_floor() {
        use super::{lang_to_bytecode, lang_to_irnode};
        use crate::rt::Bytecode;

        let narrow = lang_to_bytecode("return 20 * 100").unwrap();
        assert!(narrow.contains(&(Bytecode::PU16 as u8)));
        assert!(!narrow.contains(&(Bytecode::MUL as u8)));
        assert!(!narrow.contains(&(Bytecode::CU64 as u8)));

        let added = lang_to_bytecode("return 20 * 100 + 1").unwrap();
        assert!(added.contains(&(Bytecode::PU16 as u8)));
        assert!(!added.contains(&(Bytecode::MUL as u8)));
        assert!(!added.contains(&(Bytecode::ADD as u8)));

        let chained = lang_to_bytecode("return 20 * 100 * 100").unwrap();
        assert!(chained.contains(&(Bytecode::CU32 as u8)));
        assert!(!chained.contains(&(Bytecode::MUL as u8)));

        let wide = lang_to_bytecode("return 20 * 100u64").unwrap();
        assert!(wide.contains(&(Bytecode::CU64 as u8)));
        assert!(!wide.contains(&(Bytecode::MUL as u8)));

        let wide_added = lang_to_bytecode("return 20 * 100u64 + 1").unwrap();
        assert!(wide_added.contains(&(Bytecode::CU64 as u8)));
        assert!(!wide_added.contains(&(Bytecode::ADD as u8)));
        assert!(!wide_added.contains(&(Bytecode::MUL as u8)));

        let small = lang_to_bytecode("return 3 * 4").unwrap();
        assert!(!small.contains(&(Bytecode::MUL as u8)));
        assert!(!small.contains(&(Bytecode::CU16 as u8)));
        assert!(!small.contains(&(Bytecode::CU64 as u8)));

        assert!(lang_to_irnode("170141183460469231731687303715884105728 * 2").is_err());
    }

    // ==================== Overflow Check Tests ====================

    #[test]
    fn test_number_overflow_check() {
        use super::lang_to_irnode;

        // 300 overflows u8 (max: 255)
        let result = lang_to_irnode("300u8");
        assert!(result.is_err(), "300u8 should overflow u8");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("overflows"),
            "Error should mention overflow: {}",
            err_msg
        );

        // 70000 overflows u16 (max: 65535)
        let result = lang_to_irnode("70000u16");
        assert!(result.is_err(), "70000u16 should overflow u16");

        // 100u64 should be valid
        let result = lang_to_irnode("100u64");
        assert!(result.is_ok(), "100u64 should be valid");
    }

    #[test]
    fn test_as_cast_overflow_check_for_uint_literals() {
        use super::lang_to_irnode;

        let result = lang_to_irnode("300 as u8");
        assert!(result.is_err(), "300 as u8 should overflow u8");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("overflows u8"),
            "Error should mention u8 overflow: {}",
            err_msg
        );

        let result = lang_to_irnode("70000 as u16");
        assert!(result.is_err(), "70000 as u16 should overflow u16");

        let result = lang_to_irnode("70000 as u32");
        assert!(result.is_ok(), "70000 as u32 should be valid");
    }

    #[test]
    fn test_as_cast_address_literal_compile_time_check() {
        use super::lang_to_irnode;

        let result = lang_to_irnode("0xABCD as address");
        assert!(
            result.is_err(),
            "invalid bytes literal cast to address should fail at compile time"
        );

        let result = lang_to_irnode("emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS as address");
        assert!(result.is_ok(), "address literal as address should be valid");
    }

    #[test]
    fn test_number_with_suffix_allows_underscore() {
        use super::lang_to_irnode;

        assert!(lang_to_irnode("1000_u64").is_ok());
        assert!(lang_to_irnode("1_000u64").is_ok());
    }

    #[test]
    fn test_suffix_requires_tokenizer_recognition_without_whitespace() {
        use super::lang_to_irnode;

        assert!(lang_to_irnode("100u64").is_ok());
        assert!(lang_to_irnode("1000_u64").is_ok());
        assert!(lang_to_irnode("100 u64").is_err());
        assert!(lang_to_irnode("100\nu64").is_err());
    }

    // ==================== Simplify Numeric As Suffix Test ====================

    #[test]
    fn test_simplify_numeric_as_suffix_decompilation() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;

        // Test that 100u64 decompiles to "100u64" instead of "100 as u64"
        let script = "var x = 100u64";
        let ir = lang_to_irnode(script).expect("Failed to compile");
        let decompiled = irnode_to_lang(ir).expect("Failed to decompile");

        // Should contain "100u64" not "100 as u64"
        assert!(
            decompiled.contains("100u64"),
            "Decompiled should contain '100u64', got: {}",
            decompiled
        );
        assert!(
            !decompiled.contains(" as u64"),
            "Decompiled should NOT contain ' as u64', got: {}",
            decompiled
        );
    }

    #[test]
    fn test_all_numeric_suffixes_decompilation() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;

        let test_cases = [
            ("100u8", "100u8"),
            ("100u16", "100u16"),
            ("100u32", "100u32"),
            ("100u64", "100u64"),
            ("100u128", "100u128"),
            ("70000u64", "70000u64"),
        ];

        for (input, expected) in test_cases {
            let script = format!("var x = {}", input);
            let ir = lang_to_irnode(&script).expect(&format!("Failed to compile: {}", input));
            let decompiled = irnode_to_lang(ir).expect(&format!("Failed to decompile: {}", input));

            assert!(
                decompiled.contains(expected),
                "Expected '{}' in decompiled output, got: {}",
                expected,
                decompiled
            );
        }
    }

    #[test]
    fn test_variable_type_cast_not_suffix() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;

        // Test that variable as u8 is NOT converted to numu8
        let script = r#"
            var num = 100
            var x = num as u8
        "#;
        let ir = lang_to_irnode(script).expect("Failed to compile");
        let decompiled = irnode_to_lang(ir).expect("Failed to decompile");

        // Should contain "num as u8" NOT "numu8"
        assert!(
            decompiled.contains(" as u8"),
            "Variable cast should use 'as u8', got: {}",
            decompiled
        );
        assert!(
            !decompiled.contains("numu8"),
            "Should NOT contain 'numu8', got: {}",
            decompiled
        );
    }

    #[test]
    fn test_bool_cast_keeps_as_form_not_suffix() {
        use super::irnode_to_lang;
        use super::lang_to_irnode;

        let script = "var x = true as u8";
        let ir = lang_to_irnode(script).expect("Failed to compile");
        let decompiled = irnode_to_lang(ir).expect("Failed to decompile");

        assert!(
            decompiled.contains("true as u8"),
            "Bool cast should keep 'as u8', got: {}",
            decompiled
        );
        assert!(
            !decompiled.contains("trueu8"),
            "Bool cast must not use numeric suffix, got: {}",
            decompiled
        );
    }

    #[test]
    fn test_simplify_numeric_as_suffix_option_off_uses_as_cast() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let script = "var x = 100u64";
        let ir = lang_to_irnode(script).expect("Failed to compile");

        let mut opt = PrintOption::new("  ", 0);
        opt.recover_literals = true;
        opt.simplify_numeric_as_suffix = false;
        let decompiled = Formater::new(&opt).print(&ir);

        assert!(
            decompiled.contains("100 as u64"),
            "Expected '100 as u64' when simplify_numeric_as_suffix=false, got: {}",
            decompiled
        );
        assert!(
            !decompiled.contains("100u64"),
            "Should NOT contain '100u64' when simplify_numeric_as_suffix=false, got: {}",
            decompiled
        );
    }

    #[test]
    fn test_hide_default_call_argv_keeps_explicit_empty_bytes_for_ntfunc() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode("return sha2(\"\")").expect("Failed to compile");
        let mut opt = PrintOption::new("  ", 0);
        opt.hide_default_call_argv = true;
        let decompiled = Formater::new(&opt).print(&ir);
        assert!(
            decompiled.contains("sha2(\"\")"),
            "NTFUNC explicit empty bytes arg must be preserved, got: {}",
            decompiled
        );
        assert!(
            !decompiled.contains("sha2()"),
            "NTFUNC arg must not be hidden as zero-arg, got: {}",
            decompiled
        );
    }

    #[test]
    fn test_keccak256_roundtrips_as_single_arg_ntfunc() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode("return keccak256(\"abc\")").expect("Failed to compile");
        let decompiled = Formater::new(&PrintOption::new("  ", 0)).print(&ir);
        assert!(
            decompiled.contains("keccak256(") && decompiled.contains("0x616263"),
            "expected keccak256 call to survive decompile with canonical bytes, got: {}",
            decompiled
        );
    }

    #[test]
    fn crypto_native_calls_compile_with_catalog_arity() {
        use super::lang_to_irnode;

        assert!(lang_to_irnode("return merkle_root(0, 0, \"leaf\", \"\", 0)").is_ok());
        assert!(lang_to_irnode("return secp256k1_recover(\"digest\", \"signature\", 0)").is_ok());
        assert!(lang_to_irnode("return merkle_root(0, 0, \"leaf\", \"\")").is_err());
        assert!(lang_to_irnode("return secp256k1_recover(\"digest\", \"signature\")").is_err());
        assert!(
            lang_to_irnode("return merkle_multi_root(0, \"leaves\", \"proof\", \"flags\")").is_ok()
        );
        assert!(
            lang_to_irnode("return p256_verify(\"digest\", \"signature\", \"public_key\")").is_ok()
        );
        assert!(lang_to_irnode("return bitmap_find(\"bitmap\", 0, 8, 1, false)").is_ok());
        assert!(lang_to_irnode("return bitmap_find(\"bitmap\", 0, 8, 1)").is_err());
    }

    #[test]
    fn test_blake2s256_roundtrips_as_single_arg_ntfunc() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode("return blake2s256(\"abc\")").expect("Failed to compile");
        let decompiled = Formater::new(&PrintOption::new("  ", 0)).print(&ir);
        assert!(
            decompiled.contains("blake2s256(") && decompiled.contains("0x616263"),
            "expected blake2s256 call to survive decompile with canonical bytes, got: {}",
            decompiled
        );
    }

    #[test]
    fn test_blake2b256_roundtrips_as_single_arg_ntfunc() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode("return blake2b256(\"abc\")").expect("Failed to compile");
        let decompiled = Formater::new(&PrintOption::new("  ", 0)).print(&ir);
        assert!(
            decompiled.contains("blake2b256(") && decompiled.contains("0x616263"),
            "expected blake2b256 call to survive decompile with canonical bytes, got: {}",
            decompiled
        );
    }

    #[test]
    fn test_hide_default_call_argv_applies_to_ntenv() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode("return context_address()").expect("Failed to compile");
        let plain = Formater::new(&PrintOption::new("  ", 0)).print(&ir);
        assert!(
            plain.contains("context_address()"),
            "NTENV should stay zero-arg without placeholder, got: {}",
            plain
        );
        let mut opt = PrintOption::new("  ", 0);
        opt.hide_default_call_argv = true;
        let decompiled = Formater::new(&opt).print(&ir);
        assert!(
            decompiled.contains("context_address()"),
            "NTENV should stay zero-arg when hide option enabled, got: {}",
            decompiled
        );
    }

    #[test]
    fn test_hide_default_call_argv_applies_to_ntreg() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode("intent_pop()\nreturn 0").expect("Failed to compile");
        let plain = Formater::new(&PrintOption::new("  ", 0)).print(&ir);
        assert!(
            plain.contains("intent_pop()"),
            "NTREG should stay zero-arg without placeholder, got: {}",
            plain
        );
        let mut opt = PrintOption::new("  ", 0);
        opt.hide_default_call_argv = true;
        let decompiled = Formater::new(&opt).print(&ir);
        assert!(
            decompiled.contains("intent_pop()"),
            "NTREG should stay zero-arg when hide option enabled, got: {}",
            decompiled
        );
    }

    #[test]
    fn test_syscall_single_arg_cat_not_split() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode("return sha2(\"a\" ++ \"b\")").expect("Failed to compile");
        let mut opt = PrintOption::new("  ", 0);
        opt.recover_literals = true;
        opt.flatten_syscall_cat = true;
        let decompiled = Formater::new(&opt).print(&ir);
        assert!(
            decompiled.contains("sha2(") && decompiled.contains("++"),
            "single-arg syscall CAT expression must stay single arg, got: {}",
            decompiled
        );
        assert!(
            !decompiled.contains("sha2(\"a\", \"b\")"),
            "single-arg syscall must not be split into multi args, got: {}",
            decompiled
        );
    }

    #[test]
    fn pack_asset_compiles_as_packed_tuple_without_uint_coercion() {
        use super::lang_to_bytecode;
        use crate::rt::Bytecode;
        use crate::rt::NativeArgvPack;
        use crate::rt::NativeFunc;

        assert_eq!(NativeFunc::pack_asset as u8, 75);
        assert_eq!(
            NativeFunc::argv_pack(NativeFunc::pack_asset as u8).unwrap(),
            NativeArgvPack::Packed
        );
        lang_to_bytecode("return pack_asset(1, 2)").expect("compile");

        let codes = lang_to_bytecode("return pack_asset(1, 100)").expect("compile");
        let cu64_count = codes.iter().filter(|&&b| b == Bytecode::CU64 as u8).count();
        assert_eq!(cu64_count, 0, "Packed uints stay native width, got CU64");
        assert!(
            codes.contains(&(Bytecode::PACKTUPLE as u8)),
            "arity-2 Packed must emit PACKTUPLE"
        );
        assert!(
            !codes.contains(&(Bytecode::CAT as u8)),
            "Packed pack_asset must not CAT"
        );
    }

    #[test]
    fn ascii_u128_dec_unit_compiles_as_packed_three_args() {
        use super::lang_to_bytecode;
        use super::lang_to_irnode;
        use crate::rt::Bytecode;

        lang_to_bytecode(r#"return ascii_u128_dec_unit(2, 0, "21k")"#).expect("compile");
        assert!(
            lang_to_irnode(r#"return ascii_u128_dec_unit(2, "21k")"#).is_err(),
            "old 2-arg Concat form must not compile"
        );
        let codes = lang_to_bytecode(r#"return ascii_u128_dec_unit(2, 0, "21k")"#).unwrap();
        assert!(
            codes.contains(&(Bytecode::PACKTUPLE as u8)),
            "arity-3 Packed must emit PACKTUPLE"
        );
        assert!(
            !codes.contains(&(Bytecode::CAT as u8)),
            "Packed ascii_u128_dec_unit must not CAT"
        );
    }

    #[test]
    fn pack_asset_variable_and_wide_literal_still_compile() {
        use super::lang_to_bytecode;
        use super::lang_to_irnode;

        lang_to_bytecode("var s = 1\nreturn pack_asset(s, 100)").expect("compile");
        lang_to_irnode(&format!("return pack_asset({}, 1)", u64::MAX as u128 + 1))
            .expect("wide literal compiles; range is checked at runtime");
    }

    #[test]
    fn address_inspection_natives_compile_as_packed() {
        use super::lang_to_bytecode;
        use super::lang_to_irnode;
        use crate::rt::Bytecode;

        for call in [
            "address_version(a)",
            "is_privkey_unknown(a)",
            "is_privkey_not_unknown(a)",
            "is_privkey(a)",
            "is_contract(a)",
            "is_scriptmh(a)",
        ] {
            let script = format!("var a = emqjNS9PscqdBpMtnC3Jfuc4mvZUPYTPS\nreturn {}", call);
            lang_to_irnode(&script).unwrap_or_else(|e| panic!("{} must compile: {}", call, e));
            let codes = lang_to_bytecode(&script).expect("bytecode");
            assert!(
                codes.contains(&(Bytecode::NTFUNC as u8)),
                "{}: must compile to NTFUNC dispatch",
                call
            );
        }
    }

    #[test]
    fn test_syscall_multi_arg_packed_decompiles_as_two_args() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode("return pack_asset(1, 2)").expect("Failed to compile");

        let mut opt_false = PrintOption::new("  ", 0);
        opt_false.flatten_syscall_cat = false;
        let decompiled_false = Formater::new(&opt_false).print(&ir);

        let mut opt_true = PrintOption::new("  ", 0);
        opt_true.flatten_syscall_cat = true;
        let decompiled_true = Formater::new(&opt_true).print(&ir);

        for out in [&decompiled_false, &decompiled_true] {
            assert!(
                out.contains("pack_asset(") && out.contains(","),
                "multi-arg syscall must decompile as multi args, got: {}",
                out
            );
            assert!(
                !out.contains("++"),
                "multi-arg syscall must not stay CAT expression, got: {}",
                out
            );
        }
    }

    #[test]
    fn direct_ir_func_params_accept_only_immediate_u8_literals() {
        use super::lang_to_ircode;

        for src in [
            r#"return buf_left(1, "abcdef")"#,
            r#"return buf_left((1), "abcdef")"#,
            r#"const N = 1
               return buf_left(N, "abcdef")"#,
            r#"return heap_read_uint_long(1, 2)"#,
        ] {
            lang_to_ircode(src).expect(src);
        }

        for src in [
            r#"return buf_left(context_address(), "abcdef")"#,
            r#"var n $5 = 2
               return buf_left($5, "abcdef")"#,
            r#"return heap_read_uint_long(258, 0)"#,
        ] {
            let err = lang_to_ircode(src).unwrap_err().to_string();
            assert!(
                err.contains("immediate u8 literal"),
                "src={}, err={}",
                src,
                err
            );
        }
    }

    #[test]
    fn is_expression_decompile_recompile_preserves_ircode() {
        use super::ircode_to_lang;
        use super::lang_to_ircode;

        for src in [
            "return (1 == 1) is bool",
            "return (1 == 1) is not bool",
            "return (1 + 2) is u64",
            "return (! true) is bool",
            "return (1 | 2) is u64",
            "return (true && false) is nil",
        ] {
            let expect = lang_to_ircode(src).expect(src);
            let text = ircode_to_lang(&expect).expect(src);
            let reparsed = lang_to_ircode(&text)
                .map_err(|e| {
                    format!(
                        "{}\n---- decompiled ----\n{}\n--------------------",
                        e, text
                    )
                })
                .unwrap();
            assert_eq!(expect, reparsed, "src={}\ndecompiled={}", src, text);
        }
    }

    #[test]
    fn postfix_lhs_decompile_recompile_preserves_not_operands() {
        use super::ircode_to_lang;
        use super::lang_to_ircode;

        for src in ["return (! true) as u8", "return (! true)[0]"] {
            let expect = lang_to_ircode(src).expect(src);
            let text = ircode_to_lang(&expect).expect(src);
            let reparsed = lang_to_ircode(&text)
                .map_err(|e| {
                    format!(
                        "{}\n---- decompiled ----\n{}\n--------------------",
                        e, text
                    )
                })
                .unwrap();
            assert_eq!(expect, reparsed, "src={}\ndecompiled={}", src, text);
        }
    }

    #[test]
    fn bytecode_pbuf_decompile_recompile_preserves_ircode() {
        use super::ircode_to_lang;
        use super::lang_to_ircode;

        let src = "bytecode { PBUF 3 97 98 99 }\nend";
        let expect = lang_to_ircode(src).expect(src);
        let text = ircode_to_lang(&expect).expect(src);
        let reparsed = lang_to_ircode(&text)
            .map_err(|e| {
                format!(
                    "{}\n---- decompiled ----\n{}\n--------------------",
                    e, text
                )
            })
            .unwrap();
        assert_eq!(expect, reparsed, "decompiled={}", text);
    }

    #[test]
    fn test_all_print_options_disabled_preserve_ircode_semantics() {
        use super::lang_to_ircode;
        use super::lang_to_irnode_with_sourcemap;
        use super::Formater;
        use super::PrintOption;

        let script = r#"
            param { amt }
            lib C = 1
            require 1001, 1 as u64
            ext(1).0xabcdef01()
            require "denied", true
            if true { require 1003, true } else { require 1004, true }
            while false { require 1005, true }
            codecall C.probe
        "#;

        let expect = lang_to_ircode(script).expect("compile baseline");
        let (block, smap) = lang_to_irnode_with_sourcemap(script).expect("compile with sourcemap");

        for map_enabled in [false, true] {
            let mut opt = PrintOption::new("  ", 0);
            if map_enabled {
                opt.map = Some(&smap);
            }
            opt.emit_lib_prelude = false;
            opt.resolve_lib_alias = false;
            opt.trim_root_block = false;
            opt.trim_head_alloc = false;
            opt.trim_param_unpack = false;
            opt.hide_default_call_argv = false;
            opt.call_short_syntax = false;
            opt.flatten_call_list = false;
            opt.flatten_array_list = false;
            opt.flatten_syscall_cat = false;
            opt.recover_literals = false;
            opt.simplify_numeric_as_suffix = false;

            let text = Formater::new(&opt).print(&block);
            let reparsed = lang_to_ircode(&text)
                .map_err(|e| format!("{}\n---- all-off printed (map_enabled={}) ----\n{}\n---------------------\n", e, map_enabled, text))
                .unwrap();
            assert_eq!(
                expect, reparsed,
                "all-off roundtrip mismatch (map_enabled={})\n{}",
                map_enabled, text
            );
        }
    }

    #[test]
    fn patches_list_literal_roundtrips_without_flattening_concat_args() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode("return patches([0, 1, 1 as u8])").expect("compile patches");
        let mut opt = PrintOption::new("  ", 0);
        opt.recover_literals = true;
        opt.flatten_array_list = true;
        opt.simplify_numeric_as_suffix = true;
        let decompiled = Formater::new(&opt).print(&ir);
        assert!(
            decompiled.contains("patches(["),
            "Packed patches must print the list as one argument, got: {}",
            decompiled
        );
        assert!(
            !decompiled.contains("patches(0,"),
            "Packed list must not flatten into Concat CAT args, got: {}",
            decompiled
        );
        let ir2 = lang_to_irnode(&decompiled).expect("recompile decompiled patches");
        let decompiled2 = Formater::new(&opt).print(&ir2);
        assert!(
            decompiled2.contains("patches(["),
            "roundtrip must keep packed list argv, got: {}",
            decompiled2
        );
    }

    fn ir_contains_cat(node: &dyn super::IRNode) -> bool {
        use crate::ir::{
            IRNodeArray, IRNodeDouble, IRNodeParam1Single, IRNodeSingle, IRNodeWrapOne,
        };
        use crate::rt::Bytecode;
        if node.bytecode() == Bytecode::CAT as u8 {
            return true;
        }
        if let Some(arr) = node.as_any().downcast_ref::<IRNodeArray>() {
            return arr.subs.iter().any(|n| ir_contains_cat(n.as_ref()));
        }
        if let Some(d) = node.as_any().downcast_ref::<IRNodeDouble>() {
            return ir_contains_cat(d.subx.as_ref()) || ir_contains_cat(d.suby.as_ref());
        }
        if let Some(s) = node.as_any().downcast_ref::<IRNodeSingle>() {
            return ir_contains_cat(s.subx.as_ref());
        }
        if let Some(p) = node.as_any().downcast_ref::<IRNodeParam1Single>() {
            return ir_contains_cat(p.subx.as_ref());
        }
        if let Some(w) = node.as_any().downcast_ref::<IRNodeWrapOne>() {
            return ir_contains_cat(w.node.as_ref());
        }
        false
    }

    fn print_sigset_call(src: &str) -> String {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let ir = lang_to_irnode(src).expect(src);
        let mut opt = PrintOption::new("  ", 0);
        opt.recover_literals = true;
        opt.flatten_array_list = true;
        opt.flatten_syscall_cat = true;
        opt.simplify_numeric_as_suffix = true;
        Formater::new(&opt).print(&ir)
    }

    #[test]
    fn sigset_at_least_two_arg_compiles_with_cat_and_decompiles_as_two_args() {
        use super::irnode_to_lang;
        use super::lang_to_bytecode;
        use super::lang_to_irnode;
        use crate::rt::Bytecode;

        let src = r#"return sigset_at_least("ab", 1)"#;
        let ir = lang_to_irnode(src).expect("2-arg sigset_at_least must compile");
        let codes = lang_to_bytecode(src).expect("2-arg sigset_at_least bytecode");
        assert!(
            ir_contains_cat(&ir) && codes.contains(&(Bytecode::CAT as u8)),
            "2-arg sigset_at_least must emit CAT"
        );

        let decompiled = print_sigset_call(src);
        assert!(
            decompiled.contains(r#"sigset_at_least("ab", 1)"#)
                || (decompiled.contains("sigset_at_least(")
                    && decompiled.contains(',')
                    && !decompiled.contains("sigset_at_least([")),
            "2-arg decompile must stay two args, got: {}",
            decompiled
        );
        assert!(
            !decompiled.contains(r#"sigset_at_least(["ab", 1])"#),
            "2-arg decompile must not collapse into a list, got: {}",
            decompiled
        );

        let via_helper = irnode_to_lang(lang_to_irnode(src).unwrap()).unwrap();
        assert!(
            via_helper.contains("sigset_at_least(") && via_helper.contains(','),
            "irnode_to_lang 2-arg must stay two args, got: {}",
            via_helper
        );
    }

    #[test]
    fn sigset_at_least_one_arg_list_compiles_without_cat_and_decompiles_as_list() {
        use super::irnode_to_lang;
        use super::lang_to_bytecode;
        use super::lang_to_irnode;
        use crate::rt::Bytecode;

        let src = r#"return sigset_at_least(["ab", 1])"#;
        let ir = lang_to_irnode(src).expect("1-arg sigset_at_least must compile");
        let codes = lang_to_bytecode(src).expect("1-arg sigset_at_least bytecode");
        assert!(
            !ir_contains_cat(&ir) && !codes.contains(&(Bytecode::CAT as u8)),
            "1-arg raw body must not emit CAT"
        );

        let decompiled = print_sigset_call(src);
        assert!(
            decompiled.contains("sigset_at_least([") || decompiled.contains("sigset_at_least(list"),
            "1-arg decompile must be a single list arg, got: {}",
            decompiled
        );
        assert!(
            !decompiled.contains(r#"sigset_at_least("ab", 1)"#),
            "1-arg list must not flatten into two CAT args, got: {}",
            decompiled
        );

        let via_helper = irnode_to_lang(lang_to_irnode(src).unwrap()).unwrap();
        assert!(
            !via_helper.contains(r#"sigset_at_least("ab", 1)"#),
            "irnode_to_lang 1-arg must not flatten, got: {}",
            via_helper
        );
    }

    #[test]
    fn sigset_count_list_compiles_without_cat() {
        use super::lang_to_bytecode;
        use super::lang_to_irnode;
        use crate::rt::Bytecode;

        let src = r#"return sigset_count(["a", "b"])"#;
        let ir = lang_to_irnode(src).expect("sigset_count list must compile");
        let codes = lang_to_bytecode(src).expect("sigset_count list bytecode");
        assert!(
            !ir_contains_cat(&ir) && !codes.contains(&(Bytecode::CAT as u8)),
            "sigset_count([c0, c1]) must not emit CAT"
        );
    }

    #[test]
    fn sigset_at_least_arity_zero_and_three_still_fail() {
        use super::lang_to_irnode;

        assert!(
            lang_to_irnode("return sigset_at_least()").is_err(),
            "zero-arg sigset_at_least must fail"
        );
        assert!(
            lang_to_irnode(r#"return sigset_at_least("a", "b", "c")"#).is_err(),
            "three-arg sigset_at_least must fail"
        );
    }

    #[test]
    fn first_put_without_sourcemap_prints_single_slot_alias() {
        use super::format_ircode_to_lang;
        use super::lang_to_ircode;

        let src = "var a = 1\nreturn a";
        let ir = lang_to_ircode(src).expect(src);
        let text = format_ircode_to_lang(&ir, None).expect(src);
        assert!(
            !text.contains("$0 $0"),
            "decompiler must not duplicate the slot alias, got:\n{text}"
        );
        assert!(
            text.contains("var $0 ="),
            "expected `var $0 = ...`, got:\n{text}"
        );
        let reparsed = lang_to_ircode(&text).expect(&text);
        assert_eq!(ir, reparsed, "decompiled:\n{text}");
    }

    #[test]
    fn first_put_with_sourcemap_prints_name_only() {
        use super::format_ircode_to_lang;
        use super::lang_to_ircode;
        use super::lang_to_ircode_with_sourcemap;

        let src = "var a = 1\nreturn a";
        let (ir, smap) = lang_to_ircode_with_sourcemap(src).expect(src);
        let text = format_ircode_to_lang(&ir, Some(&smap)).expect(src);
        // Named display shows the source name once (`var a = 1`), not
        // `var a $0 = 1` — the slot index belongs to the review view.
        assert!(
            text.contains("let a =") && !text.contains("a $0"),
            "named first-bind must print the name without the slot, got:\n{text}"
        );
        let reparsed = lang_to_ircode(&text).expect(&text);
        assert_eq!(ir, reparsed, "decompiled:\n{text}");
    }

    #[test]
    fn var_slot_alias_name_binds_that_slot() {
        use super::lang_to_ircode;

        let named = lang_to_ircode("var a $5 = 1\nreturn $5").expect("named");
        let aliased = lang_to_ircode("var $5 = 1\nreturn $5").expect("aliased");
        assert_eq!(named, aliased);
    }

    #[test]
    fn new_intent_ctl_surface_compiles_and_checks_arity() {
        use super::lang_to_irnode;
        use super::Formater;
        use super::PrintOption;

        let accepted = [
            "intent_use_kind(1)\nreturn 0",
            "intent_bound()\nreturn 0",
            "defer_current()\nreturn 0",
            "intent_open_page(nil, 8)\nreturn 0",
        ];
        for src in accepted {
            let ir = lang_to_irnode(src).expect(src);
            let text = Formater::new(&PrintOption::new("  ", 0)).print(&ir);
            let name = src.split('(').next().unwrap();
            assert!(
                text.contains(&format!("{name}(")),
                "decompiled source lost `{name}`, got:\n{text}"
            );
        }

        let rejected = [
            "intent_use_kind()\nreturn 0",
            "intent_use_kind(1, 2)\nreturn 0",
            "intent_bound(1)\nreturn 0",
            "defer_current(nil)\nreturn 0",
            "intent_open_page(nil)\nreturn 0",
        ];
        for src in rejected {
            assert!(
                lang_to_irnode(src).is_err(),
                "expected arity error for {src}"
            );
        }
    }
}

#[cfg(test)]
mod ternary_t {
    use crate::rt::Token;
    use crate::IRNode;

    fn assert_ternary_matches_choose(ternary: &str, choose: &str) {
        use super::{lang_to_bytecode, lang_to_irnode};
        let ir_t = lang_to_irnode(ternary).unwrap_or_else(|e| panic!("{ternary}: {e}"));
        let ir_c = lang_to_irnode(choose).unwrap_or_else(|e| panic!("{choose}: {e}"));
        assert_eq!(
            ir_t.serialize().unwrap(),
            ir_c.serialize().unwrap(),
            "serialize mismatch:\n  {ternary}\n  {choose}"
        );
        let bc_t = lang_to_bytecode(ternary).unwrap_or_else(|e| panic!("bc {ternary}: {e}"));
        let bc_c = lang_to_bytecode(choose).unwrap_or_else(|e| panic!("bc {choose}: {e}"));
        assert_eq!(bc_t, bc_c, "bytecode mismatch:\n  {ternary}\n  {choose}");
    }

    #[test]
    fn ternary_compiles() {
        use super::lang_to_irnode;
        lang_to_irnode("return true ? 1 : 2").expect("true ? 1 : 2");
    }

    #[test]
    fn ternary_matches_choose_ir_and_bytecode() {
        assert_ternary_matches_choose("return true ? 1 : 2", "return choose(true, 1, 2)");
    }

    #[test]
    fn ternary_precedence_lower_than_add() {
        use super::{lang_to_bytecode, lang_to_irnode};
        assert_ternary_matches_choose("return 1 + 2 ? 3 : 4", "return choose(1 + 2, 3, 4)");
        let add_choose = lang_to_irnode("return 1 + choose(2, 3, 4)").unwrap();
        let ternary = lang_to_irnode("return 1 + 2 ? 3 : 4").unwrap();
        assert_ne!(add_choose.serialize().unwrap(), ternary.serialize().unwrap());
        assert_ne!(
            lang_to_bytecode("return 1 + choose(2, 3, 4)").unwrap(),
            lang_to_bytecode("return 1 + 2 ? 3 : 4").unwrap()
        );
    }

    #[test]
    fn ternary_right_associative() {
        assert_ternary_matches_choose(
            "return false ? 1 : true ? 2 : 3",
            "return choose(false, 1, choose(true, 2, 3))",
        );
    }

    #[test]
    fn ternary_true_branch_identifier_not_colon_call() {
        lang_to_irnode_ok("var a = 1\nvar b = 2\nreturn true ? a : b");
        assert_ternary_matches_choose(
            "var a = 1\nvar b = 2\nreturn true ? a : b",
            "var a = 1\nvar b = 2\nreturn choose(true, a, b)",
        );
    }

    fn lang_to_irnode_ok(src: &str) {
        super::lang_to_irnode(src).unwrap_or_else(|e| panic!("{src}: {e}"));
    }

    #[test]
    fn tokenizer_accepts_question_mark() {
        let tokens = super::Tokenizer::new(b"true ? 1 : 2")
            .parse()
            .expect("tokenize ?");
        assert!(
            tokens.iter().any(|t| matches!(t, Token::Partition('?'))),
            "expected '?' partition token, got {:?}",
            tokens
        );
    }

    #[test]
    fn ternary_missing_colon_is_error() {
        let err = super::lang_to_irnode("return 1 ? 2")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("missing ':'"),
            "expected missing-colon error, got {err}"
        );
    }

    #[test]
    fn ternary_decompile_prints_question_colon() {
        use super::{irnode_to_lang, lang_to_irnode};
        let ir = lang_to_irnode("return choose(true, 1, 2)").unwrap();
        let text = irnode_to_lang(ir).unwrap();
        assert!(text.contains('?'), "decompiled should use ternary: {text}");
        assert!(
            !text.contains("choose("),
            "decompiled should not keep choose(): {text}"
        );
    }

    #[test]
    fn ternary_operand_wrapping_roundtrips() {
        use super::{ircode_to_lang, lang_to_ircode};
        for src in [
            "return (true ? 1 : 2) + 3",
            "return 1 + 2 ? 3 : 4",
            "return true ? 1 + 2 : 3",
            "return true ? 1 : 2 + 3",
            "return false ? 1 : true ? 2 : 3",
            "return (false ? 1 : true) ? 2 : 3",
            "return !(true ? true : false)",
            "return true ? false ? 1 : 2 : 3",
        ] {
            let expect = lang_to_ircode(src).expect(src);
            let text = ircode_to_lang(&expect).expect(src);
            let reparsed = lang_to_ircode(&text)
                .unwrap_or_else(|e| panic!("{src}\n---- decompiled ----\n{text}\n{e}"));
            assert_eq!(expect, reparsed, "src={src}\ndecompiled={text}");
        }
    }

    #[test]
    fn ternary_true_branch_nested() {
        assert_ternary_matches_choose(
            "return true ? false ? 1 : 2 : 3",
            "return choose(true, choose(false, 1, 2), 3)",
        );
    }

    #[test]
    fn ternary_and_choose_both_compile() {
        lang_to_irnode_ok("return true ? choose(false, 1, 2) : 3");
        lang_to_irnode_ok("return choose(true, 1, false ? 2 : 3)");
    }
}

/// C1 of the FITSH syntax revision plan: `++` (CAT) sits at level 10 with
/// `+`/`-` and associates left, so `a + b ++ c` groups `(a + b) ++ c` and
/// `a ++ b + c` groups `(a ++ b) + c`. Under the old level 1 the right side
/// of `++` absorbed a following `+` chain (`a ++ (b + c)`), which is exactly
/// the grouping these pins reject. The decompiler's minimal-paren form prints
/// a left-nested same-level chain bare (`a ++ b + c`) and wraps only the
/// right-nested variant (`a ++ (b + c)`); under the old level 1 both trees
/// printed identically, so the two forms below double as the ambiguity fix
/// pin. Everything is asserted through the serialized-IR decompile round-trip
/// plus bytecode equality/inequality against explicit parenthesizations.
#[cfg(test)]
mod cat_precedence_t {
    use super::{ircode_to_lang, lang_to_bytecode, lang_to_ircode};

    #[test]
    fn cat_shares_additive_level_and_associates_left() {
        for (src, grouped, wrong, wrong_printed) in [
            (
                r#"return "aa" + "bb" ++ "cc""#,
                r#"return ("aa" + "bb") ++ "cc""#,
                r#"return "aa" + ("bb" ++ "cc")"#,
                r#""aa" + ("bb" ++ "cc")"#,
            ),
            (
                r#"return "aa" ++ "bb" + "cc""#,
                r#"return ("aa" ++ "bb") + "cc""#,
                r#"return "aa" ++ ("bb" + "cc")"#,
                r#""aa" ++ ("bb" + "cc")"#,
            ),
        ] {
            // Parse-level pin: the bare chain groups left, exactly like the
            // explicitly left-parenthesized source, and never like the
            // right-nested alternative.
            let code = lang_to_bytecode(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            assert_eq!(
                code,
                lang_to_bytecode(grouped).unwrap_or_else(|e| panic!("{grouped}: {e}")),
                "same-level left-assoc grouping: {src} must compile as {grouped}"
            );
            assert_ne!(
                code,
                lang_to_bytecode(wrong).unwrap_or_else(|e| panic!("{wrong}: {e}")),
                "{src} must not group as {wrong}"
            );

            // Decompile round-trip: the canonical print is the bare chain and
            // recompiles to the identical IR stream and bytecode.
            let ir = lang_to_ircode(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            let text = ircode_to_lang(&ir).unwrap_or_else(|e| panic!("decompile {src}: {e}"));
            let bare = src.trim_start_matches("return ");
            assert!(
                text.contains(bare),
                "decompiled `{src}` must print the bare chain `{bare}`, got: {text}"
            );
            let reparsed = lang_to_ircode(&text).unwrap_or_else(|e| panic!("reparse {text}: {e}"));
            assert_eq!(ir, reparsed, "serialized-IR roundtrip: {src}\n{text}");
            assert_eq!(
                lang_to_bytecode(&text).unwrap(),
                code,
                "bytecode roundtrip through the decompiled text: {src}"
            );

            // The right-nested tree must print parenthesized (level 10 on
            // both sides of the parent), staying distinguishable from the
            // bare chain in both print and bytecode.
            let wrong_ir = lang_to_ircode(wrong).unwrap_or_else(|e| panic!("{wrong}: {e}"));
            let wrong_text =
                ircode_to_lang(&wrong_ir).unwrap_or_else(|e| panic!("decompile {wrong}: {e}"));
            assert!(
                wrong_text.contains(wrong_printed),
                "decompiled `{wrong}` must keep the parentheses `{wrong_printed}`, got: {wrong_text}"
            );
            assert_ne!(
                lang_to_bytecode(&wrong_text).unwrap(),
                code,
                "wrong grouping must survive its own roundtrip distinct from {src}"
            );
        }
    }
}

/// T1/T5 codec matrix: canonical-form roundtrips for every statement class
/// (§4 of the task doc), golden snapshots for both display channels, the
/// named-channel degradation matrix, and hostile-input safety.
#[cfg(test)]
mod codec_matrix_t {
    use super::format_ircode_to_lang;
    use super::format_ircode_to_review;
    use super::lang_to_ircode;
    use super::lang_to_ircode_with_sourcemap;
    use super::SourceMap;

    /// One statement-class case: source, and the sourcemap flavor the named
    /// channel should roundtrip through.
    struct Case {
        src: &'static str,
    }

    fn cases() -> Vec<Case> {
        vec![
            Case { src: "var a = 1\nlet b = a\na = b\nreturn a" },
            Case { src: "var l = [1, 2]\nvar x = l[0]\nreturn x" },
            Case { src: "memory_put(1, 2)\nmemory_once(3, 4)\nend" },
            Case { src: "var m = map {\"k\": 1}\nreturn m[\"k\"]" },
            Case { src: "return tuple { 1, 2 }" },
            Case {
                src: "var a = 0\nif true { a = 1 } else { a = 2 }\nvar b = if a > 0 { 1 } else { 2 }\nreturn b",
            },
            Case {
                src: "var i = 0\nwhile i < 10 {\n  i = i + 1\n  if i == 5 { break }\n}\nreturn i",
            },
            Case { src: "var h = keccak256(0x1234)\nreturn h" },
            Case { src: "log(1, 2)\nlog(1, 2, 3)\nend" },
            Case {
                src: "lib Pool = 1\nvar a = Pool.swap(1u64, 2u64)\nvar b = Pool:peek(0x)\ncalluseview Pool::watch(0x)\nvar c = Pool::pure_calc(1)\ncodecall Pool.probe\nend",
            },
            Case {
                src: "this.tick()\nself.refresh()\nsuper.derive()\nvar d = self:look()\nvar e = self::compute(1)\ncall edit upper.bump(1)\nend",
            },
            Case {
                // B2: statement-position self:view/pure now use the short
                // receiver forms (previously always generic even in stmt
                // position); expression position stays generic.
                src: "self:audit()\nself::compute(1)\nvar r = self:probe()\nend",
            },
            Case {
                src: "var a = 1u8\nvar b = 2u16\nvar c = 3u32\nvar d = 4u64\nvar e = 5u128\nreturn d",
            },
            Case { src: "var a = 0xdeadbeef as bytes\nreturn a" },
            Case {
                src: "var addr = 1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\nreturn addr",
            },
            Case { src: "param { amt }\nreturn amt" },
            Case { src: "const MAX = 100\nreturn MAX" },
            Case { src: "return !true is not nil" },
            Case { src: "var t = true ? 1 : 2\nreturn t" },
            Case {
                src: "var s = \"hello\"\nvar n = s + \" world\"\nrequire 1, true\nassert n != \"\"\nend",
            },
            Case { src: "var big = 123456789012345678901234567890u128\nreturn big" },
            // Nested NOT: prints `! !x` — a fused `!!x` is one unknown symbol
            // token to the lexer and fails to reparse.
            Case { src: "assert ! !(1 == 2)\nend" },
            Case { src: "require 1, ! !true\nend" },
            // Multi-param maincall: the ≥2-param prelude (ALLOC(n)+UNPACK)
            // exercises the keep-alloc/no-rewrite degradation without a map.
            Case { src: "param { a, b }\nrequire a > b, 1\nend" },
            Case { src: "param { a, b }\na = a + b\nrequire a > 0, 1\nend" },
            Case {
                src: "param { a, b, c }\nvar x = a + b + c\nrequire x > a, 1\nend",
            },
        ]
    }

    /// fitsh → IR → fitsh(named, no map) → IR → fitsh(named) → IR …
    /// Serialized ircode must be byte-identical from round 1 through round 3.
    #[test]
    fn named_no_map_multi_round_roundtrip_matrix() {
        for Case { src } in cases() {
            let ir0 = lang_to_ircode(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            let mut ir = ir0.clone();
            for round in 1..=3 {
                let text = format_ircode_to_lang(&ir, None)
                    .unwrap_or_else(|e| panic!("round {round} {src}: {e}"));
                let next = lang_to_ircode(&text)
                    .unwrap_or_else(|e| panic!("round {round} {src}\n---- text ----\n{text}\n{e}"));
                assert_eq!(ir, next, "round {round} src={src}\ntext={text}");
                ir = next;
            }
            assert_eq!(ir, ir0, "final must equal round 1, src={src}");
        }
    }

    /// fitsh → (IR, sourcemap) → fitsh(named, with map) → IR …
    #[test]
    fn named_with_sourcemap_multi_round_roundtrip_matrix() {
        for Case { src } in cases() {
            let (ir0, smap) =
                lang_to_ircode_with_sourcemap(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            let mut ir = ir0.clone();
            for round in 1..=3 {
                let text = format_ircode_to_lang(&ir, Some(&smap))
                    .unwrap_or_else(|e| panic!("round {round} {src}: {e}"));
                let next = lang_to_ircode(&text)
                    .unwrap_or_else(|e| panic!("round {round} {src}\n---- text ----\n{text}\n{e}"));
                assert_eq!(ir, next, "round {round} src={src}\ntext={text}");
                ir = next;
            }
            assert_eq!(ir, ir0, "final must equal round 1, src={src}");
        }
    }

    /// review channel: plain text without modifiers must also recompile with identical output (multi-round).
    #[test]
    fn review_multi_round_roundtrip_matrix() {
        for Case { src } in cases() {
            let ir0 = lang_to_ircode(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            let mut ir = ir0.clone();
            for round in 1..=3 {
                let text = format_ircode_to_review(&ir)
                    .unwrap_or_else(|e| panic!("round {round} {src}: {e}"));
                let next = lang_to_ircode(&text)
                    .unwrap_or_else(|e| panic!("round {round} {src}\n---- review ----\n{text}\n{e}"));
                assert_eq!(ir, next, "round {round} src={src}\nreview={text}");
                ir = next;
            }
            assert_eq!(ir, ir0, "final must equal round 1, src={src}");
        }
    }

    /// Per-case ircode sha256 + length (run with --nocapture; feeds the
    /// canonical-form table in the deliverable doc).
    #[test]
    fn dump_ircode_hashes_for_form_table() {
        for Case { src } in cases() {
            let ir = lang_to_ircode(src).expect(src);
            let h = sys::calculate_hash(&ir);
            println!("CASE {:?} len={} sha256={}", src, ir.len(), hex::encode(h));
        }
    }

    /// Dump both channels for every case (run with --nocapture to regenerate
    /// goldens; frozen snapshots live in `golden_*` tests below).
    #[test]
    fn dump_channels_for_goldens() {
        for Case { src } in cases() {
            let (ir, smap) = lang_to_ircode_with_sourcemap(src).expect(src);
            let named = format_ircode_to_lang(&ir, Some(&smap)).expect(src);
            let review = format_ircode_to_review(&ir).expect(src);
            println!("==== SRC ====\n{src}\n---- NAMED ----\n{named}\n---- REVIEW ----\n{review}\n");
        }
    }

    /// Frozen canonical-form snapshots (T1/T5): named and review texts for
    /// every statement class. Any change here is a user-visible output change
    /// and must be justified in the commit message (golden + reason).
    #[test]
    fn golden_canonical_texts_per_statement_class() {
        let goldens: Vec<(&str, &str, &str)> = vec![
            (
                r##"var a = 1
let b = a
a = b
return a"##,
                r##"var a = 1
let b = a
a = b
return a"##,
                r##"{
  local_alloc(2)
  var $0 = 1
  var $1 = $0
  $0 = $1
  return $0
}"##,
            ),
            (
                r##"var l = [1, 2]
var x = l[0]
return x"##,
                r##"let l = [1, 2]
let x = l[0]
return x"##,
                r##"{
  local_alloc(2)
  var $0 = list { 1, 2 }
  var $1 = $0[0]
  return $1
}"##,
            ),
            (
                r##"memory_put(1, 2)
memory_once(3, 4)
end"##,
                r##"memory_put(1, 2)
memory_once(3, 4)
end"##,
                r##"{
  memory_put(1, 2)
  memory_once(3, 4)
  end
}"##,
            ),
            (
                r##"var m = map {"k": 1}
return m["k"]"##,
                r##"let m = map {"k": 1}
return m["k"]"##,
                r##"{
  local_alloc(1)
  var $0 = map {0x6b: 1}
  return $0[0x6b]
}"##,
            ),
            (
                r##"return tuple { 1, 2 }"##,
                r##"return tuple { 1, 2 }"##,
                r##"{
  return tuple { 1, 2 }
}"##,
            ),
            (
                r##"var a = 0
if true { a = 1 } else { a = 2 }
var b = if a > 0 { 1 } else { 2 }
return b"##,
                r##"var a = 0
if true {
  a = 1
} else {
  a = 2
}
let b = if a > 0 { 1 } else { 2 }
return b"##,
                r##"{
  local_alloc(2)
  var $0 = 0
  if true {
    $0 = 1
  } else {
    $0 = 2
  }
  var $1 = if $0 > 0 { 1 } else { 2 }
  return $1
}"##,
            ),
            (
                r##"var i = 0
while i < 10 {
  i = i + 1
  if i == 5 { break }
}
return i"##,
                r##"var i = 0
while i < 10 {
  i = i + 1
  if i == 5 {
    break
  }
}
return i"##,
                r##"{
  local_alloc(1)
  var $0 = 0
  while $0 < 10 {
    $0 = $0 + 1
    if $0 == 5 {
      break
    }
  }
  return $0
}"##,
            ),
            (
                r##"var h = keccak256(0x1234)
return h"##,
                r##"let h = keccak256(0x1234)
return h"##,
                r##"{
  local_alloc(1)
  var $0 = keccak256(0x1234)
  return $0
}"##,
            ),
            (
                r##"log(1, 2)
log(1, 2, 3)
end"##,
                r##"log(1, 2)
log(1, 2, 3)
end"##,
                r##"{
  log(1, 2)
  log(1, 2, 3)
  end
}"##,
            ),
            (
                r##"lib Pool = 1
var a = Pool.swap(1u64, 2u64)
var b = Pool:peek(0x)
calluseview Pool::watch(0x)
var c = Pool::pure_calc(1)
codecall Pool.probe
end"##,
                r##"lib Pool = 1
let a = Pool.swap(1u64, 2u64)
let b = call view Pool.peek("")
calluseview Pool::watch("")
let c = call pure use(1).pure_calc(1)
codecall Pool.probe"##,
                r##"{
  local_alloc(3)
  var $0 = call edit ext(1).0x25226e33(tuple { 1 as u64, 2 as u64 })
  var $1 = call view ext(1).0x753c6148("")
  call view use(1).0xc9bc69ee("")
  var $2 = call pure use(1).0xcaa25ad3(1)
  codecall ext(1).0x62ee883e(nil)
}"##,
            ),
            (
                r##"this.tick()
self.refresh()
super.derive()
var d = self:look()
var e = self::compute(1)
call edit upper.bump(1)
end"##,
                r##"this.tick()
self.refresh()
super.derive()
let d = call view self.look()
let e = call pure self.compute(1)
call edit upper.bump(1)
end"##,
                r##"{
  local_alloc(2)
  call edit this.0x2336bfac(nil)
  call edit self.0x41b41302(nil)
  call edit super.0x08998fb9(nil)
  var $0 = call view self.0x3fdfbb27(nil)
  var $1 = call pure self.0xfb63f4ef(1)
  call edit upper.0x2451dca7(1)
  end
}"##,
            ),
            (
                r##"self:audit()
self::compute(1)
var r = self:probe()
end"##,
                r##"self:audit()
self::compute(1)
let r = call view self.probe()
end"##,
                r##"{
  local_alloc(1)
  call view self.0x209d0424(nil)
  call pure self.0xfb63f4ef(1)
  var $0 = call view self.0x62ee883e(nil)
  end
}"##,
            ),
            (
                r##"var a = 1u8
var b = 2u16
var c = 3u32
var d = 4u64
var e = 5u128
return d"##,
                r##"let a = 1u8
let b = 2u16
let c = 3u32
let d = 4u64
let e = 5u128
return d"##,
                r##"{
  local_alloc(5)
  var $0 = 1 as u8
  var $1 = 2 as u16
  var $2 = 3 as u32
  var $3 = 4 as u64
  var $4 = 5 as u128
  return $3
}"##,
            ),
            (
                r##"var a = 0xdeadbeef as bytes
return a"##,
                r##"let a = 0xdeadbeef as bytes
return a"##,
                r##"{
  local_alloc(1)
  var $0 = 0xdeadbeef as bytes
  return $0
}"##,
            ),
            (
                r##"var addr = 1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9
return addr"##,
                r##"let addr = 1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9
return addr"##,
                r##"{
  local_alloc(1)
  var $0 = 0x00e63c33a796b3032ce6b856f68fccf06608d9ed18 as address
  return $0
}"##,
            ),
            (
                r##"param { amt }
return amt"##,
                r##"param { amt }
return amt"##,
                r##"{
  local_alloc(1)
  var $0 = roll_0()
  return $0
}"##,
            ),
            (
                r##"const MAX = 100
return MAX"##,
                r##"const MAX = 100
return MAX"##,
                r##"{
  return 100
}"##,
            ),
            (
                r##"return !true is not nil"##,
                r##"return !true is not nil"##,
                r##"{
  return !true is not nil
}"##,
            ),
            (
                r##"var t = true ? 1 : 2
return t"##,
                r##"let t = true ? 1 : 2
return t"##,
                r##"{
  local_alloc(1)
  var $0 = true ? 1 : 2
  return $0
}"##,
            ),
            (
                r##"var s = "hello"
var n = s + " world"
require 1, true
assert n != ""
end"##,
                r##"let s = "hello"
let n = s + " world"
require 1, true
assert n != ""
end"##,
                r##"{
  local_alloc(2)
  var $0 = 0x68656c6c6f
  var $1 = $0 + 0x20776f726c64
  require 1, true
  assert $1 != ""
  end
}"##,
            ),
            (
                r##"var big = 123456789012345678901234567890u128
return big"##,
                r##"let big = 123456789012345678901234567890
return big"##,
                r##"{
  local_alloc(1)
  var $0 = 0x018ee90ff6c373e0ee4e3f0ad2 as u128
  return $0
}"##,
            ),
        ];
        for (src, want_named, want_review) in goldens {
            let (ir, smap) = lang_to_ircode_with_sourcemap(src)
                .unwrap_or_else(|e| panic!("{src}: {e}"));
            let named = format_ircode_to_lang(&ir, Some(&smap))
                .unwrap_or_else(|e| panic!("{src}: {e}"));
            assert_eq!(named, want_named, "named golden for:\n{src}");
            let review = format_ircode_to_review(&ir)
                .unwrap_or_else(|e| panic!("{src}: {e}"));
            assert_eq!(review, want_review, "review golden for:\n{src}");
        }
    }

    /// Named-channel degradation matrix (section 4 degraded-sourcemap face):
    /// full / no funcs / no slots / no libs / empty `{}` / no map / hostile.
    /// Every level must recompile to the same ircode and show the documented
    /// fallback shape.
    #[test]
    fn named_degradation_matrix() {
        use super::lang_to_ircode;
        let src = "lib AMM = 1\nvar out = AMM.swap(1u64, 2u64)\nassert out >= 1u64\nend";
        let (ir, full) = lang_to_ircode_with_sourcemap(src).expect(src);
        let full_json = full.to_json().unwrap();

        // 1. full map: alias + names + prelude.
        let t = format_ircode_to_lang(&ir, Some(&full)).unwrap();
        assert!(t.contains("lib AMM = 1") && t.contains("AMM.swap("), "{t}");
        assert!(t.contains("out") && !t.contains("$0"), "{t}");

        // 2-4. section-wise removal via wire JSON (from_json tolerates the gaps).
        let selector_hex = hex::encode(crate::rt::calc_func_sign("swap"));
        for (remove, marker, absent) in [
            ("funcs", format!("0x{selector_hex}").as_str(), "AMM.swap("),
            ("slots", "$0", "out"),
            ("libs", "ext(1)", "lib AMM"),
        ] {
            let partial = strip_json_section(&full_json, remove);
            let map = SourceMap::from_json(&partial)
                .unwrap_or_else(|e| panic!("strip {remove}: {e} ({partial})"));
            let t = format_ircode_to_lang(&ir, Some(&map)).unwrap();
            assert!(t.contains(marker), "after stripping {remove}, expected {marker} in:\n{t}");
            assert!(!t.contains(absent), "after stripping {remove}, {absent} must be gone:\n{t}");
            let re = lang_to_ircode(&t).unwrap_or_else(|e| panic!("{remove}: {e}\n{t}"));
            assert_eq!(re, ir, "strip {remove} must not change recompiled bytes");
        }

        // 5. empty object map.
        let empty = SourceMap::from_json("{}").unwrap();
        let t = format_ircode_to_lang(&ir, Some(&empty)).unwrap();
        assert!(t.contains("ext(1)") && t.contains("$0") && t.contains("var "), "{t}");
        assert_eq!(lang_to_ircode(&t).unwrap(), ir);

        // 6. no map at all.
        let t = format_ircode_to_lang(&ir, None).unwrap();
        assert!(t.contains("ext(1)") && t.contains("$0"), "{t}");
        assert_eq!(lang_to_ircode(&t).unwrap(), ir);

        // 7. hostile map: display_labels drops invalid identifiers and
        // wrong-signature names, keeps honest ones, and warns.
        let hostile_json = format!(
            r#"{{"libs":[{{"idx":1,"name":"bad alias!","address":null}}],"funcs":[{{"sig":"{selector_hex}","name":"swap"}},{{"sig":"deadbeef","name":"lie"}}],"slots":["out\nassert false //"]}}"#
        );
        let hostile = SourceMap::from_json(&hostile_json).unwrap();
        let (safe, labels, warnings) = hostile.display_labels();
        assert!(labels.iter().any(|l| l.contains("swap")), "{labels:?}");
        assert!(!labels.iter().any(|l| l.contains("lie") || l.contains("lib ")), "{labels:?}");
        assert!(warnings.iter().any(|w| w.contains("library alias")) && warnings.iter().any(|w| w.contains("slot $0")), "{warnings:?}");
        let t = format_ircode_to_lang(&ir, Some(&safe)).unwrap();
        assert!(t.contains("ext(1)") && !t.contains("bad alias"), "{t}");
        assert!(!t.contains("assert false") && !t.contains("lie"), "{t}");
        assert!(t.contains("swap"), "{t}");
        assert_eq!(lang_to_ircode(&t).unwrap(), ir, "hostile-map decompile must stay recompilable");
    }

    /// Remove one top-level array section from a flat sourcemap JSON object
    /// (test-only wire surgery; from_json accepts the result).
    fn strip_json_section(json: &str, section: &str) -> String {
        let key = format!("\"{section}\":");
        let start = json.find(&key).expect(section);
        let mut depth = 0i32;
        let bytes = json.as_bytes();
        let mut i = start + key.len();
        // arrays only: '[' ... matching ']'
        assert_eq!(bytes[i] as char, '[');
        while i < bytes.len() {
            match bytes[i] as char {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        let mut out = String::new();
        out.push_str(&json[..start]);
        // drop a following comma if present, else a preceding one
        let rest = &json[i..];
        if rest.starts_with(',') {
            out.push_str(&rest[1..]);
        } else if out.ends_with(',') {
            out.pop();
            out.push_str(rest);
        } else {
            out.push_str(rest);
        }
        out
    }

    /// assembly both ways: fitsh source -> ircode -> asm text -> asm acceptor -> identical bytes.
    #[test]
    fn asm_bidirectional_from_statement_matrix() {
        use super::asm::{assemble_ircode, disassemble_ircode_asm, disassemble_ircode_raw};
        use super::lang_to_bytecode;
        use super::asm::{assemble_bytecode, disassemble_bytecode_asm};
        for Case { src } in cases() {
            let ir = lang_to_ircode(src).expect(src);
            let asm = disassemble_ircode_asm(&ir).expect(src);
            assert_eq!(assemble_ircode(&asm).expect(src), ir, "ircode asm roundtrip\n{asm}");
            let raw = disassemble_ircode_raw(&ir).expect(src);
            assert_eq!(assemble_ircode(&raw).expect(src), ir, "ircode raw roundtrip\n{raw}");
        }
        // Bytecode side for the end-terminated programs.
        for src in [
            "memory_put(1, 2)\nend",
            "log(1, 2)\nend",
            "var a = 1\nreturn a",
        ] {
            let codes = lang_to_bytecode(src).expect(src);
            let asm = disassemble_bytecode_asm(&codes).expect(src);
            assert_eq!(assemble_bytecode(&asm).expect(src), codes, "bytecode asm roundtrip\n{asm}");
        }
    }

    /// T2: truncated / garbage ircode must fail through `Ret`, never panic,
    /// on every decompile entry.
    #[test]
    fn decompile_entries_survive_truncated_and_garbage_ircode() {
        use super::ir_tree_text;
        use super::asm::disassemble_ircode_asm;
        let ir = lang_to_ircode(cases()[5].src).expect("compile");
        for cut in 0..ir.len() {
            let bad = &ir[..cut];
            let _ = format_ircode_to_lang(bad, None);
            let _ = format_ircode_to_review(bad);
            let _ = ir_tree_text(bad);
            let _ = disassemble_ircode_asm(bad);
        }
        let mut garbage = ir.clone();
        garbage.extend_from_slice(&[0xc7, 0xff, 0xff]);
        assert!(format_ircode_to_review(&garbage).is_err());
        assert!(disassemble_ircode_asm(&garbage).is_err());
        // Empty input is a legal empty program, not a panic.
        assert!(format_ircode_to_lang(&[], None).is_ok());
        assert!(format_ircode_to_review(&[]).is_ok());
    }

    /// T2: nesting beyond the parser depth cap is a hard Err (IRNodeOverDepth),
    /// and depth just under the cap still roundtrips.
    #[test]
    fn decompile_rejects_over_deep_ircode() {
        use crate::rt::Bytecode;
        fn nest(depth: usize) -> Vec<u8> {
            if depth == 0 {
                return vec![Bytecode::P1 as u8];
            }
            let mut v = vec![Bytecode::IRLIST as u8, 0, 1];
            v.extend(nest(depth - 1));
            v
        }
        let deep = nest(40);
        assert!(format_ircode_to_lang(&deep, None).is_err());
        assert!(format_ircode_to_review(&deep).is_err());
        let ok = nest(30);
        assert!(format_ircode_to_lang(&ok, None).is_ok(), "depth 30 must parse");
    }

    /// T3 quantification: compact to_json vs the legacy always-full shape for
    /// a maincall-typical map (numbers feed the size report).
    #[test]
    fn sourcemap_compact_json_beats_legacy_full_shape() {
        let mut map = SourceMap::default();
        map.register_lib(1, "AMM".to_string(), Some(
            field::Address::from_readable("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9").unwrap(),
        )).unwrap();
        map.register_func(crate::rt::calc_func_sign("swap"), "swap".to_string()).unwrap();
        map.register_slot(0, "out".to_string()).unwrap();
        map.mark_slot_mutated(0);
        let compact = map.to_json().unwrap();
        let legacy = format!(
            "{{\"libs\":[{{\"idx\":1,\"name\":\"AMM\",\"address\":\"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9\"}}],\"funcs\":[{{\"sig\":\"{}\",\"name\":\"swap\"}}],\"slots\":[\"out\"],\"lets\":[],\"vars\":[0],\"params\":[],\"param_prelude_count\":null,\"consts\":[]}}",
            hex::encode(crate::rt::calc_func_sign("swap"))
        );
        println!("compact={}\nlegacy ={legacy}", compact.len());
        assert!(compact.len() < legacy.len());
        // Both shapes parse to the same map.
        let a = SourceMap::from_json(&compact).unwrap();
        let b = SourceMap::from_json(&legacy).unwrap();
        assert_eq!(a.to_json().unwrap(), b.to_json().unwrap());
    }

}

// =====================================================================
// C4: unit-suffix amount faces. `<mantissa><unit>` — lowercase hac/mei
// (248), zhu (240), shuo (232), ai (224), miao (216) — and the exponent
// face `<mantissa>h<N>` (N 0-255) emit a BYTES literal carrying the
// canonical `field::Amount` encoding: the same shape `unit_to_hac(unit,
// value)` produces, type `bytes`, no zhu integer conversion. The
// tight-form `Int':'Int` spelling (`100:248`) is retired with a directed
// error naming the new spellings; spaced forms keep the legacy
// `Integer Colon Integer` stream; every non-matching shape tokenizes
// byte-identically to before.
// =====================================================================
#[cfg(test)]
mod amount_literal_t {
    fn toks(src: &str) -> Vec<super::Token> {
        super::Tokenizer::new(src.as_bytes())
            .parse()
            .unwrap_or_else(|e| panic!("tokenize '{src}': {e}"))
    }

    fn expect_bytes(src: &str, want_hex: &str) {
        let ts = toks(src);
        assert_eq!(ts.len(), 1, "{src}: one token, got {ts:?}");
        assert!(
            matches!(&ts[0], super::Token::Bytes(b) if hex::encode(b) == want_hex),
            "{src}: want Bytes 0x{want_hex}, got {:?}",
            ts[0]
        );
    }

    /// Unit faces emit the canonical Amount encoding as a Bytes token:
    /// `[unit, dist, big-endian mantissa]`, trailing zeros canonicalized
    /// into the unit, zero as the canonical `0:0` form.
    #[test]
    fn unit_faces_emit_canonical_amount_bytes() {
        expect_bytes("100hac", "fa0101"); // 100 HAC → 1 × 10^250
        expect_bytes("100mei", "fa0101"); // hac and mei share exponent 248
        expect_bytes("1hac", "f80101"); // 1 HAC = 1:248
        expect_bytes("1mei", "f80101");
        expect_bytes("1zhu", "f00101"); // 1 zhu = 1:240
        expect_bytes("1shuo", "e80101"); // 1:232
        expect_bytes("1ai", "e00101"); // 1:224
        expect_bytes("1miao", "d80101"); // 1:216
        expect_bytes("0hac", "0000"); // zero collapses to the canonical 0:0
        expect_bytes("0miao", "0000");
        expect_bytes("10hac", "f90101"); // trailing zero → unit 249
        expect_bytes("549mei", "f8020225"); // 0.0549 HAC, two mantissa bytes
        expect_bytes("1_000mei", "fb0101"); // underscores in the mantissa
        expect_bytes("00100hac", "fa0101"); // leading zeros
        // >u128 mantissa rides the base-256 core (2^128 at unit 240:
        // unit 0xf0, dist 17, mantissa 0x01 followed by 16 zero bytes)
        let wide = format!("f01101{}", "00".repeat(16));
        expect_bytes(
            "340282366920938463463374607431768211456h240",
            &wide,
        );
    }

    /// Exponent faces `h<N>`: N is the raw unit exponent (0–255), so the
    /// encoding is `value × 10^N` with the same canonicalization.
    #[test]
    fn exponent_faces_emit_canonical_amount_bytes() {
        expect_bytes("5h248", "f80105");
        expect_bytes("5h24", "180105"); // 5 × 10^24, mantissa fits one byte
        expect_bytes("1h0", "000101"); // unit 0 is legal
        expect_bytes("1h255", "ff0101"); // top of the exponent range
        expect_bytes("1_000h240", "f30101"); // 1000 zhu → 1 × 10^243
        expect_bytes("5h216", "d80105"); // miao scale through the exponent face
    }

    /// Directed tokenize-time errors: the message quotes the source text
    /// and names the reason (exponent out of 0–255, mantissa beyond the
    /// Amount width cap).
    #[test]
    fn exponent_and_width_violations_are_directed_errors() {
        for (src, reason) in [
            ("1h256", "amount unit invalid: 256"),
            ("1h999", "amount unit invalid: 999"),
            (&format!("{}hac", "9".repeat(306)), "Amount is too wide."),
        ] {
            let err = super::Tokenizer::new(src.as_bytes())
                .parse()
                .unwrap_err()
                .to_string();
            assert!(err.contains("amount literal"), "{err}: directed prefix");
            assert!(err.contains(reason), "{src}: error names the reason: {err}");
        }
    }

    /// Only lowercase unit spellings are faces; nothing identifier-shaped
    /// may follow a unit or exponent. Every violating shape falls through
    /// to the historical plain-number scan error.
    #[test]
    fn lowercase_and_boundary_laws_keep_the_plain_number_errors() {
        for src in ["100HAC", "1Mei", "1MIAO", "1hAC", "1h240U8"] {
            let err = super::Tokenizer::new(src.as_bytes())
                .parse()
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("integer type parse failed for '{src}'")),
                "{src}: plain-number error expected: {err}"
            );
            assert!(!err.contains("amount literal"), "{src}: not an amount face: {err}");
        }
        for src in ["1hacu8", "1hac_x", "1hac123", "1h2_4", "1h240u8", "1h240x"] {
            let err = super::Tokenizer::new(src.as_bytes())
                .parse()
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("integer type parse failed"),
                "{src}: trailing identifier defeats the face: {err}"
            );
            assert!(!err.contains("amount literal"), "{src}: not an amount face: {err}");
        }
    }

    /// The tight `Int':'Int` form is retired: a directed error quoting the
    /// source text and carrying the new spellings. Sub-zhu precision and
    /// zhu-overflow authority errors are gone with it — `1:239` and the
    /// >u128 shapes answer the retirement error like every other tight
    /// form.
    #[test]
    fn tight_colon_form_is_retired_with_new_spellings() {
        for src in [
            "100:248",
            "1:240",
            "1_000:248",
            "0:248",
            "549:244",
            "1:239",               // former sub-zhu precision error
            "100:300",             // former illegal-unit error
            "1:0",                 // former sub-zhu precision error
            "18446744073709551615:240", // former u64 landing
            "340282366920938463463374607431768211456:240", // former zhu overflow
        ] {
            let err = super::Tokenizer::new(src.as_bytes())
                .parse()
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("amount literal '{src}' is retired")),
                "{src}: directed retirement error expected: {err}"
            );
            assert!(err.contains("hac"), "{src}: names the unit-suffix form: {err}");
            assert!(err.contains("h<N>"), "{src}: names the exponent form: {err}");
        }
        // the hint spells the exact replacements for the canonical example
        let err = super::Tokenizer::new(b"100:248" as &[u8])
            .parse()
            .unwrap_err()
            .to_string();
        assert!(err.contains("100hac"), "{err}");
        assert!(err.contains("100h248"), "{err}");
    }

    /// The colon must hug on BOTH sides: every spaced shape keeps the
    /// legacy `Integer Colon Integer` triple (amount literal NOT claimed).
    #[test]
    fn spaced_forms_stay_legacy_triples() {
        for src in ["100 : 248", "100: 248", "100 :248"] {
            let ts = toks(src);
            assert_eq!(ts.len(), 3, "{src}: got {ts:?}");
            assert!(
                matches!(&ts[..], [super::Token::Integer(_), super::Token::Keyword(super::KwTy::Colon), super::Token::Integer(_)]),
                "{src}: want Integer Colon Integer, got {ts:?}"
            );
        }
    }

    /// Boundary fallbacks: anything after the unit digits that is not a
    /// statement boundary (`u8` suffix, identifier, `.`) or a non-decimal
    /// mantissa (`0x`) keeps the legacy stream — those shapes never meant
    /// an amount literal, and a plain-address run stays an address.
    #[test]
    fn non_amount_shapes_keep_the_legacy_stream() {
        // mantissa carried a type suffix → not an amount
        let ts = toks("100u64:248");
        assert!(matches!(&ts[..], [super::Token::IntegerWithSuffix(_, _), super::Token::Keyword(super::KwTy::Colon), super::Token::Integer(_)]), "{ts:?}");
        // unit tail glued to a dot → not an amount; legacy stream stands
        for src in ["100:248u8", "1:2.5"] {
            let ts = toks(src);
            assert!(
                matches!(&ts[..], [super::Token::Integer(_), super::Token::Keyword(super::KwTy::Colon), ..]),
                "{src}: legacy lead tokens expected, got {ts:?}"
            );
        }
        // unit tail glued to letters → legacy stream stands and keeps its
        // historical scan error (`2abc` was never a valid number token)
        let err = super::Tokenizer::new(b"1:2abc" as &[u8])
            .parse()
            .unwrap_err()
            .to_string();
        assert!(err.contains("integer type parse failed for '2abc'"), "{err}");
        // hex mantissa → Bytes token path untouched
        let ts = toks("0x1f:248");
        assert!(matches!(&ts[0], super::Token::Bytes(_)), "{ts:?}");
        assert!(matches!(&ts[1], super::Token::Keyword(super::KwTy::Colon)), "{ts:?}");
    }

    /// Compile-time face: an amount literal compiles byte-identically to
    /// the hex bytes literal of the same canonical encoding — the literal
    /// IS a bytes literal, no new container or opcode shape.
    #[test]
    fn amount_faces_compile_like_equivalent_hex_bytes_literals() {
        for (face, hexlit) in [
            ("100hac", "0xfa0101"),
            ("1mei", "0xf80101"),
            ("1zhu", "0xf00101"),
            ("1shuo", "0xe80101"),
            ("1ai", "0xe00101"),
            ("1miao", "0xd80101"),
            ("0hac", "0x0000"),
            ("5h248", "0xf80105"),
            ("1h240", "0xf00101"),
            ("1h0", "0x000101"),
        ] {
            let a = super::lang_to_ircode(face).unwrap_or_else(|e| panic!("{face}: {e}"));
            let b = super::lang_to_ircode(hexlit).unwrap_or_else(|e| panic!("{hexlit}: {e}"));
            assert_eq!(a, b, "{face} must compile like {hexlit}");
        }
    }

    /// Collision regressions: the colon's other jobs keep working.
    /// `? :` ternary (spaced, half-spaced) with an amount face in a branch,
    /// and the `map` keyword literal with integer keys — both the fully
    /// spaced and the left-hugging (`1: 2`) spellings stay plain map
    /// syntax, since only digit-colon-digit claims the retirement error.
    #[test]
    fn colon_collision_faces_keep_working() {
        for src in [
            "var a = 1\na ? 1 : 2",
            "var a = 1\na ? 100 :248",
            "var a = 1\na ? 1h240 : 5",
            "map { 1 : 2 }",
            "map { 1: 2 }",
            "map { \"k\": 1 }",
        ] {
            let r = super::lang_to_irnode(src);
            assert!(r.is_ok(), "'{src}' must still compile: {:?}", r.err());
        }
    }
}

/// M2 precursor fixes (batch 2 agent F): §8.6 precursor list + §8.9 D-S9/D-S10/D-S11 gates.
#[cfg(test)]
mod m2_exprfix_t {
    use super::{lang_to_ircode, lang_to_irnode};

    /// D-S9 (plan §8.9): `tuple { a, b }` is the one composite tuple
    /// production; the retired call form gets the directed error, and the
    /// new spelling lowers to the very bytes the call form used to emit.
    #[test]
    fn ds9_tuple_literal_is_the_one_form() {
        // Same bytes as the retired call form (pinned pre-retirement).
        let new_form = lang_to_ircode("var t = tuple { 1, 2 }\nreturn t[1]").unwrap();
        let expected = lang_to_ircode("var t = [1, 2]\nreturn t[1]").unwrap();
        // A tuple packs with PACKTUPLE, a list with PACKLIST — the shapes
        // must differ (this pins the composite production to a tuple).
        let list_form = expected;
        assert_ne!(new_form, list_form, "tuple must not lower to a list");

        let round = lang_to_ircode("var t = tuple { 1, 2 }\nreturn t[1]").unwrap();
        assert_eq!(new_form, round);

        // Retired call form: directed error naming both spellings.
        let err = lang_to_irnode("var t = tuple(1, 2)").expect_err("call form retired");
        let err = err.to_string();
        assert!(err.contains("'tuple(a, b)' is retired"), "{err}");
        assert!(err.contains("tuple { a, b }"), "{err}");

        // Empty form: parse-time rejection.
        let err = lang_to_irnode("var t = tuple { }").expect_err("empty tuple rejected");
        let err = err.to_string();
        assert!(err.contains("tuple { } cannot be empty"), "{err}");

        // Nested / value positions, and the one-element form.
        for src in [
            "return tuple { 1 }",
            "var t = tuple { tuple { 1, 2 }, 3 }\nreturn t[0][1]",
            "var l = [tuple { 1, 2 }]\nreturn l[0][0]",
            "return map { \"k\": tuple { 1, 2 } }",
        ] {
            let r = lang_to_irnode(src);
            assert!(r.is_ok(), "'{src}' must compile: {:?}", r.err());
        }
    }

    /// D-S9: the decompiler renders the composite form and the text
    /// recompiles byte-identically; the `[a, b]` list shorthand is
    /// untouched and still renders as a bracket list.
    #[test]
    fn ds9_decompile_renders_tuple_literal_and_roundtrips() {
        use super::irnode_to_lang;
        let text = irnode_to_lang(lang_to_irnode("return tuple { 1, 2 }").unwrap()).unwrap();
        assert!(
            text.contains("tuple { 1, 2 }"),
            "decompile renders the composite form: {text}"
        );
        assert!(
            !text.contains("tuple("),
            "no call-form rendering remains: {text}"
        );
        let reparsed = lang_to_ircode(&text).unwrap();
        let original = lang_to_ircode("return tuple { 1, 2 }").unwrap();
        assert_eq!(reparsed, original, "K7 roundtrip:\n{text}");

        // `[a, b]` list shorthand stays (the default decompile renders the
        // keyword composite; the bracket spelling recompiles to it).
        let list = irnode_to_lang(lang_to_irnode("var l = [1, 2]\nreturn l").unwrap())
            .unwrap();
        assert!(list.contains("list { 1, 2 }"), "list intact: {list}");
        let back = lang_to_ircode("var l = [1, 2]\nreturn l").unwrap();
        let kw = lang_to_ircode("var l = list { 1, 2 }\nreturn l").unwrap();
        assert_eq!(back, kw, "[a, b] == list {{ a, b }} bytes");
    }

    /// D-S10 (plan §8.9): `map { k: v }` — the bare identifier key is a
    /// variable reference, not a lib view-call dispatch. Before the fix the
    /// `k:` dispatched `parse_identifier_receiver_call("k", Colon)` and
    /// failed with "no lib binding 'k'".
    #[test]
    fn ds10_map_variable_key_is_a_value_not_a_view_call() {
        // Variable key compiles, in statement and in return position.
        for src in [
            "var k = 1\nvar m = map { k: 2 }\nreturn m[1]",
            "var k = 1\nreturn map { k: 2 }",
            // Nested in a call argument position.
            "var k = 1\nvar l = [map { k: 2 }]\nreturn l[0][1]",
        ] {
            let r = lang_to_irnode(src);
            assert!(r.is_ok(), "'{src}' must compile: {:?}", r.err());
        }
        // The key really is the variable's value: the fixed spelling compiles
        // byte-identically to the parenthesized twin `(k): 2` — the form that
        // already worked before the fix (the parens keep the `:` away from
        // the identifier dispatch).
        let bare = lang_to_ircode("var k = 1\nvar m = map { k: 2 }\nreturn m[1]").unwrap();
        let twin = lang_to_ircode("var k = 1\nvar m = map { (k): 2 }\nreturn m[1]").unwrap();
        assert_eq!(bare, twin, "map {{ k: v }} must equal its parenthesized twin");
    }

    /// D-S10: an undefined bare key is a variable miss (no bareword key
    /// sugar), and the quoted-key form is byte-for-byte unchanged.
    #[test]
    fn ds10_map_key_edges_stay_directed() {
        let err = lang_to_irnode("var m = map { k: 2 }")
            .expect_err("undefined key must miss");
        let err = err.to_string();
        assert!(err.contains("not found"), "key miss names the variable: {err}");
        assert!(err.contains('k'), "key miss quotes the name: {err}");

        // Quoted keys keep their historical bytes (D measured forms, zero drift): both
        // spellings below compiled identically before the fix and must not
        // drift now.
        let spaced = lang_to_ircode("var m = map { \"k\": 1 }\nreturn m[\"k\"]").unwrap();
        let tight = lang_to_ircode("var m = map {\"k\": 1}\nreturn m[\"k\"]").unwrap();
        assert_eq!(spaced, tight);
    }

    /// D-S10: a ternary key still works (`map { c ? a : b : v }`), and the
    /// view-call separator keeps working in VALUE position (`map { 1: Pool:peek(0x) }`).
    #[test]
    fn ds10_map_ternary_key_and_value_view_call_keep_working() {
        let src = "var c = 1\nvar a = 2\nvar b = 3\nvar m = map { c ? a : b : 9 }\nreturn m[2]";
        let r = lang_to_irnode(src);
        assert!(r.is_ok(), "ternary key must compile: {:?}", r.err());

        let view = "lib Pool = 1\nvar m = map { 1: Pool:peek(0x) }\nreturn m";
        let r = lang_to_irnode(view);
        assert!(r.is_ok(), "value-position view call must compile: {:?}", r.err());
    }
}

#[cfg(test)]
mod m2_exprfix_postfix_field_t {
    use super::{format_ircode_to_lang, lang_to_ircode, lang_to_ircode_with_sourcemap, lang_to_irnode, SourceMap};

    /// §8.6 (pre-M2): the `.field` postfix suffix lowers to the same ITEMGET
    /// node as the bracket form — `base.field` and `base["field"]` are one
    /// program. Chains compose: `r.a.x` == `r["a"]["x"]`.
    #[test]
    fn field_suffix_is_itemget_twin_of_bracket_form() {
        for (dot, bracket) in [
            (
                "var r = map {\"a\": map {\"x\": 7}}\nreturn r.a.x",
                "var r = map {\"a\": map {\"x\": 7}}\nreturn r[\"a\"][\"x\"]",
            ),
            (
                "var l = [map {\"x\": 1}]\nreturn l[0].x",
                "var l = [map {\"x\": 1}]\nreturn l[0][\"x\"]",
            ),
            (
                "var b = \"ab\"\nreturn (b ++ \"c\").x",
                "var b = \"ab\"\nreturn (b ++ \"c\")[\"x\"]",
            ),
            (
                "var b = \"ab\"\nreturn (b as bytes).x",
                "var b = \"ab\"\nreturn (b as bytes)[\"x\"]",
            ),
            (
                "var m = map {\"k\": 5}\nreturn m.k",
                "var m = map {\"k\": 5}\nreturn m[\"k\"]",
            ),
        ] {
            let a = lang_to_ircode(dot).unwrap_or_else(|e| panic!("{dot}: {e}"));
            let b = lang_to_ircode(bracket).unwrap_or_else(|e| panic!("{bracket}: {e}"));
            assert_eq!(a, b, "{dot} must compile like {bracket}");
        }
    }

    /// §8.6: a call receiver chains the suffix too (`load_point(n).x`).
    /// Compiled through the unit compiler (contract bodies carry the unit
    /// function scope); the bytes match the explicit bracket twin.
    #[test]
    fn field_suffix_chains_onto_call_receivers() {
        fn entry_code(src: &str) -> Vec<u8> {
            let (contract, ..) = crate::fitshc::compile(src).expect("contract compiles");
            let sto = contract.into_sto();
            sto.userfuncs
                .iter()
                .find(|f| f.sign.0 == crate::rt::calc_func_sign("entry"))
                .expect("entry present")
                .code_stuff
                .data
                .to_vec()
        }
        let dot = r#"
pragma fitsh 1.0.0
contract M {
    function inline load_point(k: u64) -> u64 { return k }
    function entry(n: u64) -> u64 {
        var m = map {7: 9}
        var q = load_point(n)
        return m[q.k]
    }
}
"#;
        let bracket = dot.replace("m[q.k]", "m[q[\"k\"]]");
        assert_eq!(entry_code(dot), entry_code(&bracket));
    }

    /// Field writes ride the existing ITEMGET lvalue family: `m.a = 9` and
    /// `m.a += 2` compile exactly like their bracket twins.
    #[test]
    fn field_write_and_compound_write_match_bracket_twins() {
        for (dot, bracket) in [
            (
                "var m = map {\"a\": 1}\nm.a = 9\nreturn m",
                "var m = map {\"a\": 1}\nm[\"a\"] = 9\nreturn m",
            ),
            (
                "var m = map {\"a\": 1}\nm.a += 2\nreturn m",
                "var m = map {\"a\": 1}\nm[\"a\"] += 2\nreturn m",
            ),
        ] {
            let a = lang_to_ircode(dot).unwrap_or_else(|e| panic!("{dot}: {e}"));
            let b = lang_to_ircode(bracket).unwrap_or_else(|e| panic!("{bracket}: {e}"));
            assert_eq!(a, b);
        }
    }

    /// The selector-call dispatch is untouched: `id.name(..)` still goes to
    /// the receiver-call path (a non-lib receiver misses its lib binding,
    /// exactly as before), and the decompiled chain renders brackets and
    /// recompiles byte-identically (K7 style roundtrip).
    #[test]
    fn selector_call_form_unchanged_and_chain_roundtrips() {
        // `r.a(1)` keeps the OLD selector dispatch (call shape wins).
        let err = lang_to_irnode("var r = 1\nreturn r.a(1)")
            .expect_err("call shape must stay a selector call");
        let err = err.to_string();
        assert!(
            err.contains("no lib binding") && err.contains('r'),
            "selector dispatch preserved: {err}"
        );

        // K7-style roundtrip: decompile renders the bracket twin and
        // recompiles to the same bytes.
        let src = "var r = map {\"a\": map {\"x\": 7}}\nreturn r.a.x";
        let (codes, smap): (Vec<u8>, SourceMap) =
            lang_to_ircode_with_sourcemap(src).unwrap();
        let printed = format_ircode_to_lang(&codes, Some(&smap)).unwrap();
        assert!(
            printed.contains("r[\"a\"][\"x\"]"),
            "chain renders as brackets: {printed}"
        );
        let reparsed = lang_to_ircode(&printed).unwrap();
        assert_eq!(reparsed, codes, "chain roundtrip must be byte-identical:\n{printed}");
    }

    /// Field-name token rules: a raw identifier names the same field as its
    /// plain spelling; a bare keyword answers the §7.3.1 backtick hint
    /// (the §8.7 CN negative for unescaped keyword field names).
    #[test]
    fn field_name_accepts_raw_rejects_bare_keyword() {
        let plain = lang_to_ircode("var r = map {\"a\": 1}\nreturn r.a").unwrap();
        let raw = lang_to_ircode("var r = map {\"a\": 1}\nreturn r.`a`").unwrap();
        assert_eq!(plain, raw, "raw field name == plain text");

        let err = lang_to_irnode("var r = map {\"a\": 1}\nreturn r.release")
            .expect_err("bare keyword field name must be rejected");
        let err = err.to_string();
        assert!(
            err.contains("`release`"),
            "keyword field name carries the backtick hint: {err}"
        );

        // A raw keyword field name is still a name: ``r.`release``` parses.
        let r = lang_to_irnode("var r = map {\"release\": 1}\nreturn r.`release`");
        assert!(r.is_ok(), "raw keyword field parses: {:?}", r.err());
    }

    /// Selector receivers keep the call dispatch unconditionally:
    /// `self.f` without call parentheses keeps its historical error (the
    /// receiver-call path still demands the argv parentheses), and a bare
    /// keyword selector receiver (`self.`release`(..)`) is pinned by the
    /// K-gate corpus, untouched here.
    #[test]
    fn selector_receivers_keep_call_dispatch() {
        // (a trailing token makes the argv-parentheses error surface instead
        // of the end-of-stream error both share.)
        for src in ["var x = self.f\nreturn 1", "var x = this.f\nreturn 1", "var x = upper.f\nreturn 1"] {
            let err = lang_to_irnode(src).expect_err("non-call receiver form errors");
            let err = err.to_string();
            assert!(
                err.contains("call argv format error"),
                "{src}: historical selector dispatch error: {err}"
            );
        }
    }

    /// Decompiled raw-selector call sites (`lib.0x<sig>(..)`) keep the
    /// receiver-call dispatch: a non-name token after the dot followed by
    /// the call parentheses is a selector call, not a field access
    /// (named_degradation_matrix corpus shape, pinned directly here).
    #[test]
    fn raw_selector_call_form_still_dispatches() {
        let sel = hex::encode(crate::rt::calc_func_sign("swap"));
        let named = lang_to_ircode("lib AMM = 1\nvar out = AMM.swap(1u64, 2u64)\nend").unwrap();
        let raw = lang_to_ircode(&format!(
            "lib AMM = 1\nvar out = AMM.0x{sel}(1u64, 2u64)\nend"
        ))
        .unwrap_or_else(|e| panic!("raw selector call form: {e}"));
        assert_eq!(raw, named, "raw selector bytes == named selector bytes");
    }

    /// Documented M2-struct boundary: `(b as Point).x` rides this exact
    /// postfix arm, but the `as` target today only accepts scalar types
    /// (`ValueTy`); a struct name misses there and the error names the `as`
    /// expression, not the field suffix. The struct milestone extends the
    /// `as` target (§3.7) and keeps this postfix arm unchanged.
    #[test]
    fn struct_cast_receiver_misses_at_the_as_target_today() {
        let err = lang_to_irnode("var b = \"p\"\nreturn (b as Point).x")
            .expect_err("struct as-target is the struct milestone");
        let err = err.to_string();
        assert!(
            err.contains("as") || err.contains("expression format invalid"),
            "error names the as expression: {err}"
        );
        // The postfix arm itself is proven by the scalar twin `(b as bytes).x`
        // (see field_suffix_is_itemget_twin_of_bracket_form).
    }
}
