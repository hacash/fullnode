//! T4: parameters that omit their type.
//!
//! `function entry(x)` compiles to the `()` signature plus an injected
//! `param { x }` prelude — byte-identical to the hand-written form — so one
//! untyped parameter binds the whole call data (scalar or tuple), several
//! untyped parameters unpack it (UNPACK constrains the count), and abstracts
//! must keep explicit types.

#![cfg(test)]

use crate::contract::ContractSto;
use crate::ir::IRNode;
use crate::rt::FnParamShape;
use field::Encode;

fn sto_of(src: &str) -> ContractSto {
    match crate::fitshc::compile(src) {
        Ok((contract, _, _)) => contract.into_sto(),
        Err(e) => panic!("{src}: {e}"),
    }
}

fn compile_ok(src: &str) -> (ContractSto, Vec<String>) {
    match crate::fitshc::compile_with_warnings(src) {
        Ok(((contract, _, _), warnings)) => (contract.into_sto(), warnings),
        Err(e) => panic!("{src}: {e}"),
    }
}

fn compile_err(src: &str) -> String {
    match crate::fitshc::compile(src) {
        Ok(_) => panic!("expected error: {src}"),
        Err(e) => e.to_string(),
    }
}

fn userfunc<'a>(sto: &'a ContractSto, name: &str) -> &'a crate::contract::ContractUserFunc {
    sto.userfuncs
        .iter()
        .find(|f| f.sign.0 == crate::rt::calc_func_sign(name))
        .unwrap_or_else(|| panic!("missing function {name}"))
}

const HEAD: &str = "pragma fitsh 1.0.0\ncontract Probe {\n    ";
const TAIL: &str = "\n}\n";

fn contract_of(body: &str) -> String {
    format!("{HEAD}{body}{TAIL}")
}

/// `function entry(x)` and the hand-written `param { x }` form must produce
/// bit-identical function entries: same code bytes, same `()` pmdf.
#[test]
fn untyped_single_param_is_byte_identical_to_manual_param_block() {
    let untyped = contract_of("function external entry(x) -> u8 {\n        return x\n    }");
    let manual = contract_of(
        "function external entry() -> u8 {\n        param { x }\n        return x\n    }",
    );
    let (sto_a, _) = compile_ok(&untyped);
    let (sto_b, _) = compile_ok(&manual);

    let fa = userfunc(&sto_a, "entry");
    let fb = userfunc(&sto_b, "entry");
    assert_eq!(fa.code_stuff.data.to_vec(), fb.code_stuff.data.to_vec());
    assert_eq!(fa.code_stuff.conf, fb.code_stuff.conf);
    assert_eq!(fa.pmdf.encode(), fb.pmdf.encode());
    // the untyped form compiles to the `()` signature: no declared types
    assert_eq!(fa.pmdf.param_count(), 0);
}

#[test]
fn untyped_multi_params_are_byte_identical_to_manual_param_block() {
    let untyped = contract_of("function external pair(a, b) -> u8 {\n        return a\n    }");
    let manual = contract_of(
        "function external pair() -> u8 {\n        param { a b }\n        return a\n    }",
    );
    let (sto_a, _) = compile_ok(&untyped);
    let (sto_b, _) = compile_ok(&manual);
    let fa = userfunc(&sto_a, "pair");
    let fb = userfunc(&sto_b, "pair");
    assert_eq!(fa.code_stuff.data.to_vec(), fb.code_stuff.data.to_vec());
    assert_eq!(fa.pmdf.encode(), fb.pmdf.encode());
}

/// The injected prelude registers the parameter names in the source map, so
/// the contract map carries them for the `any` annotation.
#[test]
fn untyped_params_register_source_map_names() {
    let src = &contract_of("function external entry(x) { return x }");
    let ((_, smaps, _), _) = match crate::fitshc::compile_with_warnings(src) {
        Ok((out, w)) => (out, w),
        Err(e) => panic!("{src}: {e}"),
    };
    let entry_map = smaps
        .iter()
        .find(|(name, _)| name == "entry")
        .expect("entry source map");
    let json = entry_map.1.to_json().unwrap();
    assert!(json.contains(r#""params":["x"]"#), "smap: {json}");
    assert!(json.contains(r#""param_prelude_count":1"#), "smap: {json}");
}

#[test]
fn abstract_rejects_untyped_params() {
    let err = compile_err(&contract_of(
        "abstract PermitHACD(to, count: u32, names: bytes) {\n        return 1\n    }",
    ));
    assert!(err.contains("cannot omit its type"), "{err}");
    assert!(err.contains("PermitHACD"), "{err}");
    assert!(err.contains("'to'"), "{err}");
}

#[test]
fn mixed_typed_and_untyped_params_are_rejected() {
    let err = compile_err(&contract_of(
        "function external mix(a: u64, b) {\n        return a\n    }",
    ));
    assert!(err.contains("mixes typed and untyped parameters"), "{err}");
    let err = compile_err(&contract_of(
        "function external mix(a, b: u64) {\n        return a\n    }",
    ));
    assert!(err.contains("mixes typed and untyped parameters"), "{err}");
}

#[test]
fn untyped_parameter_requires_comma_or_close() {
    let err = compile_err(&contract_of(
        "function external bad(a b) {\n        return a\n    }",
    ));
    assert!(err.contains("expected ':' or ',' after parameter"), "{err}");
}

/// rv64im kernel declarations keep their own `name: bytes` grammar; an
/// omitted type stays the existing hard error.
#[test]
fn rv64im_functions_still_require_typed_params() {
    let err = compile_err(&contract_of(
        "function rv64im kern(data) -> bytes = 0x4843463101000000000000040000100000000001000000",
    ));
    assert!(err.contains("expected ':' after arg name"), "{err}");
}

/// A `bytecode` body is a raw assembly stream — the injected `param { .. }`
/// prelude has no meaning there, so omitted types are rejected up front.
#[test]
fn raw_bytecode_functions_reject_untyped_params() {
    let err = compile_err(&contract_of("function bytecode open(x) { 0x1200e85fde5d }"));
    assert!(err.contains("cannot carry one"), "{err}");
}

/// Macro expansion runs ahead of compilation and must leave the injected
/// prelude untouched; the result stays byte-identical to the hand-written
/// form.
#[test]
fn untyped_params_work_with_macros_and_consts() {
    let src = r#"
pragma fitsh 1.0.0
contract MacroUntyped {
    const BASE = 3
    define bump($v, $out) {
        var t = $v + BASE
        var $out = t
    }
    function external entry(x) -> u8 {
        macro bump(x, y)
        return y
    }
}
"#;
    let (sto, warnings) = compile_ok(src);
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    let manual = src.replace("entry(x)", "entry()").replace(
        "        macro bump(x, y)",
        "        param { x }\n        macro bump(x, y)",
    );
    let (sto_manual, _) = compile_ok(&manual);
    let fa = userfunc(&sto, "entry");
    let fb = userfunc(&sto_manual, "entry");
    assert_eq!(fa.code_stuff.data.to_vec(), fb.code_stuff.data.to_vec());
    assert_eq!(fa.pmdf.encode(), fb.pmdf.encode());
}

/// Calling a function declared `()` with arguments compiles — the data is
/// discarded — but warns. Untyped-parameter functions are `()` at the
/// signature level and must NOT warn: their parameters receive the data.
#[test]
fn calling_zero_param_function_with_args_warns() {
    let src = &contract_of(
        "function external take(x) {\n        return self.noargs(1, 2)\n    }\n    \
         function external noargs() {\n        return 2\n    }",
    );
    let (_, warnings) = compile_ok(src);
    assert!(
        warnings.iter().any(|w| w.contains("'noargs'")
            && w.contains("declared '()'")
            && w.contains("2 argument")),
        "warnings: {warnings:?}"
    );

    // forward reference (callee parsed after the caller) warns too
    let src = &contract_of(
        "function external noargs() {\n        return 2\n    }\n    \
         function external take(x) {\n        return self.noargs(1)\n    }",
    );
    let (_, warnings) = compile_ok(src);
    assert!(
        warnings.iter().any(|w| w.contains("'noargs'")),
        "warnings: {warnings:?}"
    );

    // correct arity: no warning; untyped `()` signature called with args: no warning
    let src = &contract_of(
        "function external take(x) {\n        return self.entry(1, 2)\n    }\n    \
         function external entry(x) {\n        return x\n    }",
    );
    let (_, warnings) = compile_ok(src);
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
}

/// The shape pre-scan classifies every declared function of the contract
/// (rv64im kernels included — the same table drives call-site checks).
#[test]
fn shape_scan_classifies_functions() {
    use crate::fitshc::collect::scan_func_shapes_with_rv64im;
    use crate::lang::Tokenizer;
    let src = r#"
pragma fitsh 1.0.0
contract Scan {
    function external a()
    function external b(x: u64)
    function external entry(x)
    function external pair(a, b)
    function external mix(a: u64, b)
    function rv64im kern(data: bytes) -> bytes
    abstract PermitHACD(to: address, count: u32, names: bytes) { return 1 }
}
"#;
    let tokens = Tokenizer::new(src.as_bytes()).parse().unwrap();
    let shapes = scan_func_shapes_with_rv64im(&tokens);
    let shape = |name: &str| {
        shapes
            .get(&crate::rt::calc_func_sign(name))
            .unwrap_or_else(|| panic!("missing shape for {name}"))
            .shape
    };
    assert_eq!(shape("a"), FnParamShape::Zero);
    assert_eq!(shape("b"), FnParamShape::Typed(1));
    assert_eq!(shape("entry"), FnParamShape::Untyped(1));
    assert_eq!(shape("pair"), FnParamShape::Untyped(2));
    // mixed is left to the full parser (which rejects it)
    assert!(!shapes.contains_key(&crate::rt::calc_func_sign("mix")));
    // rv64im kernels are included in the call-check table
    assert!(shapes.contains_key(&crate::rt::calc_func_sign("kern")));
}

/// Decompile → recompile must converge for untyped-parameter bodies: the
/// decompiled text carries its own `param { x }` prelude line, and
/// recompiling it (no injected args) reproduces the same IR.
#[test]
fn untyped_param_body_roundtrips_through_decompile() {
    use crate::lang::format_ircode_to_lang;
    // C2/G7: a DECLARED-return function may not fall off the end, so the
    // empty-body roundtrip shape pins against the void signature (no
    // `-> u8`); the returning bodies keep it.
    for (body, ret) in [
        ("return x", " -> u8"),
        ("var t = x\nreturn t", " -> u8"),
        ("", ""),
    ] {
        // `ircode` keeps the function payload as serialized IR, which is
        // what the decompiler consumes.
        let src = &contract_of(&format!(
            "function external ircode entry(x){ret} {{\n        {body}\n    }}"
        ));
        let ((_, smaps, _), _) = match crate::fitshc::compile_with_warnings(src) {
            Ok((out, w)) => (out, w),
            Err(e) => panic!("{src}: {e}"),
        };
        let smap = smaps.iter().find(|(n, _)| n == "entry").unwrap().1.clone();
        let sto = sto_of(src);
        let fa = userfunc(&sto, "entry");
        // ircode payloads are stored as raw block content (no IRBLOCK header)
        let ircodes = fa.code_stuff.data.to_vec();
        let text = format_ircode_to_lang(&ircodes, Some(&smap))
            .unwrap_or_else(|e| panic!("decompile {src}: {e}"));
        assert!(text.contains("param { x }"), "decompiled: {text}");

        let tokens = crate::lang::Tokenizer::new(text.as_bytes())
            .parse()
            .unwrap();
        let (irnodes, _, _) =
            match crate::fitshc::compile_body::compile_body(tokens, vec![], &[], &[], true) {
                Ok(out) => out,
                Err(e) => panic!("recompile {text}: {e}"),
            };
        let next = crate::ir::drop_irblock_wrap(irnodes.serialize().unwrap()).unwrap();
        assert_eq!(next, ircodes, "round-trip mismatch for body {body:?}");
    }
}

/// Runtime semantics through the real VM entry: deploy the compiled contract
/// and drive calls with hand-built Construct bodies (`CALLSELFPURE` exercises
/// the pmdf check plus the injected `param { .. }` prelude, exactly the path
/// a chain call takes). Functions return their value to Construct, whose
/// return-value check reports non-nil results in the revert message.
#[cfg(feature = "execute")]
mod runtime {
    use super::*;
    use crate::machine::VmRequest;
    use crate::machine::test_ctx::TestCtx;
    use crate::rt::{AbstCall, Bytecode::*, CodePkg, CodeStuff, CodeType, calc_func_sign};
    use base::Context as _;

    const SRC: &str = r#"
pragma fitsh 1.0.0
contract Untyped {
    function entry(x) {
        return x
    }
    function pair(a, b) {
        return a
    }
    function dropargs() {
        return 0
    }
}
"#;

    fn install(ctx: &mut TestCtx, sto: &ContractSto, addr: &crate::value::ContractAddress) {
        let mut st = crate::state::VMState::wrap(&mut ctx.layer);
        st.contract_set(addr, sto);
        st.contract_edition_set(addr, &sto.calc_edition());
    }

    fn drive_call(name: &str, push: &[u8]) -> Vec<u8> {
        let mut prog = push.to_vec();
        prog.push(CALLSELFPURE as u8);
        prog.extend_from_slice(&calc_func_sign(name));
        prog.push(RET as u8);
        prog
    }

    /// push a 2-byte-be? no: PU8 immediate value
    fn push_u8(v: u8) -> Vec<u8> {
        vec![PU8 as u8, v]
    }

    /// push an n-item tuple whose items are the given u8 values
    fn push_tuple(items: &[u8]) -> Vec<u8> {
        let mut prog = Vec::new();
        for &v in items {
            prog.extend(push_u8(v));
        }
        prog.extend(push_u8(items.len() as u8));
        prog.push(PACKTUPLE as u8);
        prog
    }

    fn run(body: Vec<u8>) -> sys::Ret<(base::GasBuckets, crate::Value)> {
        let sto = sto_of(SRC);
        let mut ctx = TestCtx::new();
        ctx.install_native_vm();
        let addr = crate::value::ContractAddress::must([
            1u8, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
        ]);
        install(&mut ctx, &sto, &addr);
        // attach a Construct hook that runs the driver program
        let mut sto = {
            let read = crate::state::VMStateRead::wrap(&ctx.layer);
            read.contract(&addr).unwrap().unwrap()
        };
        let mut abst = crate::contract::ContractAbstCall::default();
        abst.sign = field::Fixed1::from([AbstCall::Construct as u8]);
        abst.code_stuff = CodeStuff::try_from(CodePkg {
            conf: CodeType::Bytecode as u8,
            data: body,
        })
        .unwrap();
        sto.abstcalls.push(abst).unwrap();
        install(&mut ctx, &sto, &addr);
        ctx.vm_call(base::VmEntry::Raw(Box::new(VmRequest::Abst {
            kind: AbstCall::Construct,
            contract_addr: addr.clone(),
            intent_scope: None,
            param: crate::Value::Nil,
        })))
        .map(|(g, v): (base::GasBuckets, Box<dyn std::any::Any>)| {
            (g, *v.downcast::<crate::Value>().unwrap())
        })
    }

    /// entry(x): a scalar call data binds to x whole.
    #[test]
    fn entry_untyped_binds_scalar_call_data() {
        let err = run(drive_call("entry", &push_u8(5)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("code 5"), "err={err}");
    }

    /// entry(x): a tuple call data binds to x whole — not unpacked.
    #[test]
    fn entry_untyped_binds_tuple_call_data() {
        let err = run(drive_call("entry", &push_tuple(&[7, 9])))
            .unwrap_err()
            .to_string();
        assert!(err.contains("object"), "err={err}");
        assert!(err.contains('7') && err.contains('9'), "err={err}");
    }

    /// pair(a, b): a 2-item tuple unpacks into a and b.
    #[test]
    fn pair_untyped_unpacks_exact_tuple() {
        let err = run(drive_call("pair", &push_tuple(&[3, 4])))
            .unwrap_err()
            .to_string();
        assert!(err.contains("code 3"), "err={err}");
    }

    /// pair(a, b): a 3-item tuple exceeds the declared slot budget — the
    /// UNPACK prelude traps (count is constrained by the unpack instruction).
    #[test]
    fn pair_untyped_rejects_wider_tuple() {
        let err = run(drive_call("pair", &push_tuple(&[1, 2, 3])))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("OutOfStack") || err.contains("stack"),
            "err={err}"
        );
    }

    /// pair(a, b): a scalar call data cannot be unpacked.
    #[test]
    fn pair_untyped_rejects_scalar_call_data() {
        let err = run(drive_call("pair", &push_u8(3)))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("CompoOpNotMatch") || err.contains("compo") || err.contains("Compo"),
            "err={err}"
        );
    }

    /// `()` semantics unchanged: arguments to a zero-parameter function are
    /// popped and discarded; the call still succeeds.
    #[test]
    fn zero_param_function_discards_call_data() {
        let (gas, val) = run(drive_call("dropargs", &push_tuple(&[1, 2]))).unwrap();
        assert_eq!(val, crate::Value::U8(0));
        assert!(gas.total() > 0);
    }
}
