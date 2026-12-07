//! C3-B3 R5 (CHANGES C3, ruling IV-1): the rv64 kernel PARAMETER tests —
//! the value-form struct parameter (wire `bytes`, ABI unchanged), the
//! entry decode guard armed at **L3 only**, the C5-4 bool normalization
//! terminal sequence, the eager address version check, the `-> Point`
//! return law, and the kernel BODY's A-family ladder (the body half of
//! the ruling — k_ladder rides the contract's guard level with no
//! special rule).
//!
//! The injected guard sequence is the CURRENT main terminal state —
//! `build_entry_decode_guard`'s fixed head (the C1/D-S12 total == W
//! check) + the eager address CTO units + the C5-4 bool units — flowing
//! through the same `with_structs` channel as every other guard site, so
//! the sequence evolves with the shared builder by construction. The rv64
//! lowering consumes the run as ONE native unit (entry_guard_run_parts +
//! the statement-walk arm): the slot GET evaluates to the wire
//! descriptor, the length check faults assert(1) on a mismatch, each
//! address unit faults CastFail(71) on a non-supported version byte,
//! each bool unit faults on a non-canonical field byte, the tail POP
//! drops the wire.

#![cfg(test)]

use super::super::*;
use crate::calc::{CalcFnObj, CalcRunLimits};
use crate::lang::Tokenizer;
use crate::lang::syntax::GuardLevel;

const PARAM_CONTRACT: &str = r#"contract S3P {
  struct Point { x: u64, y: u64 }
  struct WithBool { f: u64, b: bool }
  struct WithAddr { a: address, f: u64 }
  struct Ladder { a: address, f: u64, b: bool }
  function rv64im k_add(p: Point) -> bytes {
    return (p.x + p.y) as bytes
  }
  function rv64im k_bool(w: WithBool) -> bytes {
    return w.b as bytes
  }
  function rv64im k_id(p: Point) -> bytes {
    return p as bytes
  }
  function rv64im k_ladder(w: bytes) -> bytes {
    var q = w as Ladder
    var r = Point { x: 1u64, y: 2u64 }
    r.y = r.x + 2u64
    return q as bytes
  }
  function rv64im k_addr(p: WithAddr) -> bytes {
    return p as bytes
  }
  function rv64im k_addr_field(w: bytes) -> bytes {
    var d = w as WithAddr
    return d.f as bytes
  }
  function rv64im k_addr_freeze(w: bytes) -> bytes {
    var d = w as WithAddr
    var r = Point { x: 1u64, y: 2u64 }
    r.y = r.x + 2u64
    return d as bytes
  }
}"#;

/// The kernel's runnable container at a given guard level — the same
/// lowering path the library compile uses (compile_rv64im_body_kernel_at
/// with the level-threaded struct env).
fn kernel_container_at(level: GuardLevel, kernel: &str) -> Vec<u8> {
    let tokens = Tokenizer::new(PARAM_CONTRACT.as_bytes())
        .parse_with_spans()
        .unwrap();
    let env =
        crate::fitshc::parse_top::kernel_struct_env_for_kernel(&tokens.0, kernel, level).unwrap();
    // the kernel's body tokens: the same collection the build tool uses
    let body = crate::fitshc::collect::collect_calc_requests(PARAM_CONTRACT)
        .unwrap()
        .into_iter()
        .find(|r| r.name == kernel)
        .unwrap_or_else(|| panic!("kernel '{kernel}' body not collected"))
        .body
        .unwrap_or_default();
    crate::fitshc::kernel::compile_rv64im_body_kernel_at(
        kernel,
        body,
        &[],
        Some(match kernel {
            "k_bool" | "k_ladder" | "k_addr_field" | "k_addr_freeze" => "w",
            _ => "p",
        }),
        &[],
        &[],
        &[],
        &crate::fitshc::kernel::Rv64imBodyMeta::default(),
        &crate::fitshc::kernel::format_space_cap(),
        None,
        &env,
    )
    .unwrap_or_else(|e| panic!("kernel '{kernel}' must compile at {level:?}: {e}"))
}

fn run_container(code: &[u8], input: &[u8]) -> Result<Vec<u8>, u64> {
    let cap = SpaceCap::new(0);
    let container = crate::fitshc::kernel::decode_container(code)
        .unwrap_or_else(|e| panic!("container decode: {e}"));
    let _ = cap;
    let fno = CalcFnObj::build_v1(container).unwrap();
    let exec = fno.run(
        input,
        CalcRunLimits {
            cycles: 50_000_000,
            resource: -1,
            deadline: None,
        },
    );
    match exec.result {
        Ok(out) => Ok(out),
        Err(_) => Err(exec.exit_code),
    }
}

#[test]
fn r5_param_guard_armed_at_l3_only() {
    // IV-1: the entry guard arms at L3 ONLY — L0/L1/L2 keep the plain
    // (unguarded) kernel bytes; L3 carries the injected run
    let l0 = kernel_container_at(GuardLevel::L0, "k_add");
    let l1 = kernel_container_at(GuardLevel::L1, "k_add");
    let l2 = kernel_container_at(GuardLevel::L2, "k_add");
    let l3 = kernel_container_at(GuardLevel::L3, "k_add");
    assert_eq!(l0, l1, "L0 == L1 (no arming)");
    assert_eq!(
        l1, l2,
        "L1 == L2 (kernels are instance-internal — L2's external-only \
         arming never fires)"
    );
    assert_ne!(l2, l3, "L3 carries the injected guard run");

    // runtime: the good blob passes at BOTH levels (the guard is a
    // pass-through for well-formed wire)
    let good = [
        0, 0, 0, 0, 0, 0, 0, 3, // x
        0, 0, 0, 0, 0, 0, 0, 4, // y
    ];
    let l2_run = run_container(&l2, &good).unwrap();
    assert_eq!(l2_run, vec![0, 0, 0, 0, 0, 0, 0, 7], "L2: x+y unguarded");
    let l3_run = run_container(&l3, &good).unwrap();
    assert_eq!(
        l3_run,
        vec![0, 0, 0, 0, 0, 0, 0, 7],
        "L3: x+y guarded, well-formed wire passes"
    );

    // runtime: the malformed blob faults the L3 guard (assert(1)) — and
    // computes garbage at L2 (the unguarded bytes-law hazard the guard
    // exists to close)
    let short = [0, 0, 0, 0, 0, 0, 0, 3];
    let err = run_container(&l3, &short).unwrap_err();
    assert_eq!(
        err, 1,
        "L3: the length AST faults assert(1) on a short wire"
    );
    // the unguarded body faults at its own FIELD-READ face (CastFail 71 —
    // the y read runs past the 8-byte wire), NOT the guard's assert(1):
    // the two fault codes distinguish guard-faults from body-faults
    let l2_err = run_container(&l2, &short).unwrap_err();
    assert_eq!(l2_err, 71, "L2: the field read's own face, not the guard");
}

#[test]
fn r5_param_bool_norm_terminal_sequence() {
    // C5-4 (terminal state at the R5 sequence): the bool field's byte
    // must be the canonical 0/1 — a non-canonical byte faults the guard
    // at L3; the canonical values pass and read back
    let l3 = kernel_container_at(GuardLevel::L3, "k_bool");
    let l2 = kernel_container_at(GuardLevel::L2, "k_bool");
    assert_ne!(l2, l3, "L3 carries the bool-norm units");
    let mut blob = vec![0u8; 8];
    blob[7] = 5; // f = 5
    let canon1 = {
        let mut v = blob.clone();
        v.push(1); // b = true
        v
    };
    let canon0 = {
        let mut v = blob.clone();
        v.push(0);
        v
    };
    let noncanon = {
        let mut v = blob.clone();
        v.push(2); // b = 2 — NOT a canonical bool
        v
    };
    assert_eq!(run_container(&l3, &canon1).unwrap(), vec![1]);
    assert_eq!(run_container(&l3, &canon0).unwrap(), vec![0]);
    let err = run_container(&l3, &noncanon).unwrap_err();
    assert_eq!(
        err, 1,
        "L3: the bool AST faults assert(1) on a non-canonical field byte"
    );
    // L2: no guard unit — but the FIELD READ's own bool law still
    // canonicalizes on read (CTO Bool: nonzero → true): the guard's job
    // at L3 is to reject the wire BEFORE such silent reshaping
    assert_eq!(
        run_container(&l2, &noncanon).unwrap(),
        vec![1],
        "L2: no entry guard — the read-side bool law reshapes silently"
    );
}

/// `-> Point` (the wire-return law): the kernel returns the parameter's
/// wire; the identical body computes identically on the VM channel (the
/// decode-roundtrip twin — the VM side decodes the wire back to the
/// struct and re-freezes it).
#[test]
fn r5_param_return_point_twin() {
    let l2 = kernel_container_at(GuardLevel::L2, "k_id");
    let good = [0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4];
    let rv = run_container(&l2, &good).unwrap();
    assert_eq!(rv, good, "rv64: the wire returns unchanged");

    #[cfg(feature = "execute")]
    {
        use base::Vm;
        let body = r#"var p = Point { x: 3u64, y: 4u64 }
return p as bytes"#;
        let tokens = crate::lang::Tokenizer::new(body.as_bytes())
            .parse()
            .unwrap();
        let tokens_c = crate::lang::Tokenizer::new(PARAM_CONTRACT.as_bytes())
            .parse_with_spans()
            .unwrap();
        let mut env = crate::fitshc::parse_top::kernel_struct_env_for_kernel(
            &tokens_c.0,
            "k_id",
            GuardLevel::L2,
        )
        .unwrap();
        env.param_l1 = Vec::new();
        env.framed_entry = false;
        let ir = crate::lang::syntax::Syntax::new(tokens)
            .with_structs(env)
            .parse()
            .unwrap()
            .0;
        let mut buf = Vec::new();
        ir.codegen_into(&mut buf).unwrap();
        let mut vm = crate::machine::NativeVm::new(1, crate::machine::test_ctx::STUB_VM_PARAMS);
        let mut ctx = crate::machine::test_ctx::TestCtx::new();
        let err = vm
            .call(
                &mut ctx,
                base::VmEntry::Raw(Box::new(crate::machine::VmRequest::Main {
                    code_type: crate::rt::CodeType::Bytecode,
                    codes: buf.into(),
                })),
            )
            .expect_err("nonzero bytes return must revert")
            .to_string();
        let marker = "bytes 0x";
        let pos = err
            .rfind(marker)
            .unwrap_or_else(|| panic!("no bytes in {err}"));
        let hex = &err[pos + marker.len()..];
        let hex = hex.trim_end_matches(|c: char| !(c.is_ascii_digit() || c.is_ascii_hexdigit()));
        let vm_out: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex byte"))
            .collect();
        assert_eq!(rv, vm_out, "backend parity (the `-> Point` wire law)");
    }
}

/// A Ladder wire: 21B address (the given version byte) ++ BE(f) ++ the
/// bool byte. `Ladder { a: address, f: u64, b: bool }` — 30 bytes.
fn ladder_wire(version: u8, f: u64, b: u8) -> Vec<u8> {
    let mut v = vec![version];
    v.extend(std::iter::repeat(0xAAu8).take(field::Address::SIZE - 1));
    v.extend(f.to_be_bytes());
    v.push(b);
    v
}

/// IV-1 (the body half): the kernel BODY's A-family ladder follows the
/// contract's guard level with no special rule. The k_ladder body carries
/// the two level-riding sites — an `as Ladder` decode of an address+bool
/// struct (the A-family ladder: L0 retypes with zero instructions, L1
/// takes the structural skeleton, L2+ appends the eager address CTO and
/// the C5-4 bool normalization) and a level-free value-form construction
/// with a field read/write (the R3/R4 chains, identical bytes at every
/// level, proving the DIFFERENCE is the guard, not the body). No struct
/// parameter → no L3-only site → L2 == L3 (the param guard's own ladder
/// is r5_param_guard_armed_at_l3_only).
///
/// The bad-source matrix pins each tier's exact face:
///   short wire       L0 passes through / L1 assert(1) / L2+ assert(1)
///   non-canonical bool byte   L0 passes / L1 lenient pass / L2+ assert(1)
///   bad address version byte  L0 passes / L1 lenient pass / L2+ CastFail(71)
#[test]
fn r5_kernel_body_a_family_ladder() {
    let l0 = kernel_container_at(GuardLevel::L0, "k_ladder");
    let l1 = kernel_container_at(GuardLevel::L1, "k_ladder");
    let l2 = kernel_container_at(GuardLevel::L2, "k_ladder");
    let l3 = kernel_container_at(GuardLevel::L3, "k_ladder");
    assert_ne!(l0, l1, "L0 omits the skeleton (the retype decode)");
    assert_ne!(l1, l2, "L1 omits the address/bool units (full strength)");
    assert_eq!(l2, l3, "L2 == L3 (no L3-only body site in this kernel)");

    let good = ladder_wire(1, 5, 1);
    let short = good[..8].to_vec();
    let bad_bool = ladder_wire(1, 5, 2);
    let bad_addr = ladder_wire(3, 5, 1);

    // the good wire computes (a pass-through roundtrip) at EVERY level
    for (level, code) in [("L0", &l0), ("L1", &l1), ("L2", &l2), ("L3", &l3)] {
        let out = run_container(code, &good)
            .unwrap_or_else(|e| panic!("{level}: the good wire must compute (exit {e})"));
        assert_eq!(out, good, "{level}: the decoded wire returns unchanged");
    }

    // L0: every bad source flows straight through (zero guard bytes) —
    // the unguarded wire law the ladder exists to close
    for (name, blob) in [
        ("short", &short),
        ("bad bool", &bad_bool),
        ("bad addr", &bad_addr),
    ] {
        let out = run_container(&l0, blob)
            .unwrap_or_else(|e| panic!("L0 {name}: the bad source must pass through (exit {e})"));
        assert_eq!(out, *blob, "L0 {name}: the raw wire returns unchanged");
    }

    // L1: the skeleton catches the structural bad (assert(1)) but stays
    // lenient on the field-level semantics (no address eager CTO, no bool
    // normalization — registration row A, the skeleton tier)
    let err = run_container(&l1, &short).unwrap_err();
    assert_eq!(
        err, 1,
        "L1: the skeleton's length AST faults on a short wire"
    );
    for (name, blob) in [("bad bool", &bad_bool), ("bad addr", &bad_addr)] {
        let out = run_container(&l1, blob)
            .unwrap_or_else(|e| panic!("L1 {name}: the skeleton must stay lenient (exit {e})"));
        assert_eq!(out, *blob, "L1 {name}: the raw wire returns unchanged");
    }

    // L2+: full strength — the bool unit faults assert(1) and the eager
    // address CTO faults CastFail(71); the exact interpreter faces, in
    // the interpreter's order (head AST, then CTOs, then bool ASTs)
    let err = run_container(&l2, &short).unwrap_err();
    assert_eq!(err, 1, "L2: the length AST fires before the units");
    let err = run_container(&l2, &bad_bool).unwrap_err();
    assert_eq!(err, 1, "L2: the bool unit faults the assert exit");
    let err = run_container(&l2, &bad_addr).unwrap_err();
    assert_eq!(err, 71, "L2: the eager CTO faults the CastFail face");
    // L3 is byte-identical to L2 — one behavioral spot-check
    let err = run_container(&l3, &bad_addr).unwrap_err();
    assert_eq!(err, 71, "L3: the same full-strength faces as L2");
}

/// IV-1 (the param half, the address leg): the ENTRY guard's eager
/// address unit — an address-field struct parameter compiles at L3 (the
/// guard run carries the CTO version check) and the supported-version
/// set {0, 1, 5} is the exact pass law: a non-supported version byte
/// faults the CTO's CastFail(71) at L3, while L2 (no arming on kernels)
/// lets the same blob compute unguarded.
#[test]
fn r5_param_entry_guard_address_version() {
    let l2 = kernel_container_at(GuardLevel::L2, "k_addr");
    let l3 = kernel_container_at(GuardLevel::L3, "k_addr");
    assert_ne!(
        l2, l3,
        "L3 carries the injected entry run (with the CTO unit)"
    );

    let wire = |version: u8| -> Vec<u8> {
        let mut v = vec![version];
        v.extend(std::iter::repeat(0xBBu8).take(field::Address::SIZE - 1));
        v.extend(7u64.to_be_bytes());
        v
    };

    // the supported version edges all pass at L3
    for v in [0u8, 1u8, 5u8] {
        let blob = wire(v);
        let out = run_container(&l3, &blob)
            .unwrap_or_else(|e| panic!("L3 version {v}: must pass the eager CTO (exit {e})"));
        assert_eq!(out, blob, "L3 version {v}: the wire returns unchanged");
    }
    // a non-supported version faults the CTO's CastFail(71) at L3 …
    let err = run_container(&l3, &wire(3)).unwrap_err();
    assert_eq!(err, 71, "L3: the eager CTO faults CastFail on version 3");
    // … while L2 keeps the plain unguarded kernel (the byte law hazard)
    let out = run_container(&l2, &wire(3))
        .unwrap_or_else(|e| panic!("L2 version 3: no arming, must compute (exit {e})"));
    assert_eq!(out, wire(3), "L2: the raw wire returns unchanged");
}

/// A WithAddr wire: 21B address (the given version byte) ++ BE(f) —
/// `WithAddr { a: address, f: u64 }` — 29 bytes, NO trailing bool field
/// (the decode's unit run ENDS at the eager address-CTO unit).
fn addr_wire(version: u8, f: u64) -> Vec<u8> {
    let mut v = vec![version];
    v.extend(std::iter::repeat(0xCCu8).take(field::Address::SIZE - 1));
    v.extend(f.to_be_bytes());
    v
}

/// N17's a4–a7 minimal pair (the G-05 address-epilogue leg, flipped green
/// by the N18 node_res_ty fix): a body-level `as` decode whose unit run
/// ENDS at the ADDRESS unit (`WithAddr` — no trailing bool field) is
/// usable downstream — scalar field read (a6, `k_addr_field`) and
/// interleaved construction + whole freeze (a5, `k_addr_freeze`). Pre-fix
/// both died at the rv64 lower ("block used as a value has no value
/// child": the IRBLOCK arm typed through `subs.last()` and the address
/// unit's POP tail leaves the block without a retval child) while the
/// bool-terminal twins passed (a4 = k_ladder above, a7 = the s5_ladder
/// corpus k_bool/WithBool faces). The full-strength guard faces ride the
/// same block: the length head faults assert(1) on a truncated wire, the
/// eager CTO faults CastFail(71) on a bad version byte.
#[test]
fn r5_kernel_body_addr_terminal_decode_usable() {
    let l2_field = kernel_container_at(GuardLevel::L2, "k_addr_field");
    let l2_freeze = kernel_container_at(GuardLevel::L2, "k_addr_freeze");

    let good = addr_wire(1, 5);
    // a6: the scalar field read consumes the address-terminal decode
    let out = run_container(&l2_field, &good)
        .unwrap_or_else(|e| panic!("a6: the field read must compute (exit {e})"));
    assert_eq!(
        out,
        5u64.to_be_bytes().to_vec(),
        "a6: f reads through the address-terminal decode"
    );
    // a5: interleaved construction + whole freeze — byte-identical refreeze
    let out = run_container(&l2_freeze, &good)
        .unwrap_or_else(|e| panic!("a5: the whole freeze must compute (exit {e})"));
    assert_eq!(out, good, "a5: the whole freeze refreezes byte-identical");

    // the full-strength faces of the SAME address-terminal block (L2+):
    let err = run_container(&l2_field, &good[..8].to_vec()).unwrap_err();
    assert_eq!(err, 1, "truncated wire: the length head faults assert(1)");
    let err = run_container(&l2_freeze, &addr_wire(3, 5)).unwrap_err();
    assert_eq!(err, 71, "bad version: the eager CTO faults CastFail(71)");
}
