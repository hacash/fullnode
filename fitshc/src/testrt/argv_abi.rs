//! V3: argv ABI — single module for pack / unpack / burn nodes.
//!
//! The submit-time burn-in prologue, the view hook's argv packing, and the
//! hook-table's `unpack_argv` share one Value↔bytecode law (§3.3.1).

use sys::{Ret, errf};
use vm::ir as vir;
use vm::{Bytecode, IRNode, Value};

/// Unpack a hook/maincall argv Value into a flat argument list
/// (Nil → `[]`, single → `[v]`, Tuple → elements).
pub fn unpack_argv(param: Value) -> Vec<Value> {
    match param {
        Value::Nil => Vec::new(),
        Value::Tuple(t) => t.to_vec(),
        other => vec![other],
    }
}

/// Emit IR nodes for one runtime Value (the burn / view pack path).
pub fn value_ir_nodes(v: &Value, out: &mut Vec<Box<dyn IRNode>>) -> Ret<()> {
    match v {
        Value::Nil => out.push(vir::push_nil()),
        Value::Bool(b) => out.push(vir::push_inst(if *b {
            Bytecode::PTRUE
        } else {
            Bytecode::PFALSE
        })),
        Value::U8(n) => out.push(vir::push_num(*n as u128)),
        Value::U16(n) => out.push(vir::push_num(*n as u128)),
        Value::U32(n) => out.push(vir::push_num(*n as u128)),
        Value::U64(n) => out.push(vir::push_num(*n as u128)),
        Value::U128(n) => out.push(vir::push_num(*n)),
        Value::Bytes(b) => out.push(vir::push_bytes(b)?),
        Value::Address(a) => out.push(vir::push_addr(*a)),
        Value::Tuple(t) => {
            for item in t.to_vec() {
                value_ir_nodes(&item, out)?;
            }
            out.push(vir::push_num(t.len() as u128));
            out.push(vir::push_inst(Bytecode::PACKTUPLE));
        }
        Value::Compo(c) if c.is_list() => {
            let list = c.list_ref()?;
            if list.is_empty() {
                out.push(vir::push_inst(Bytecode::NEWLIST));
            } else {
                for item in list.iter() {
                    value_ir_nodes(item, out)?;
                }
                out.push(vir::push_num(list.len() as u128));
                out.push(vir::push_inst(Bytecode::PACKLIST));
            }
        }
        Value::Compo(c) if c.is_map() => {
            let map = c.map_ref()?;
            for (k, val) in map.iter() {
                value_ir_nodes(&Value::Bytes(k.clone()), out)?;
                value_ir_nodes(val, out)?;
            }
            out.push(vir::push_num((map.len() * 2) as u128));
            out.push(vir::push_inst(Bytecode::PACKMAP));
        }
        Value::Handle(..) => return errf!("cannot burn a handle value into a maincall payload"),
        Value::Compo(_) => return errf!("cannot burn a non-list compo value"),
    }
    Ok(())
}

fn emit_declared_cast(out: &mut Vec<Box<dyn IRNode>>, ty: vm::ValueTy) {
    use vm::ValueTy::*;
    let Some(last) = out.pop() else { return };
    let casted = match ty {
        U8 => vir::push_single(Bytecode::CU8, last),
        U16 => vir::push_single(Bytecode::CU16, last),
        U32 => vir::push_single(Bytecode::CU32, last),
        U64 => vir::push_single(Bytecode::CU64, last),
        U128 => vir::push_single(Bytecode::CU128, last),
        Bytes => vir::push_single(Bytecode::CBYTES, last),
        Address => vir::push_single_p1_hr(true, Bytecode::CTO, vm::ValueTy::Address as u8, last),
        _ => last,
    };
    out.push(casted);
}

pub fn codegen_nodes(nodes: &[Box<dyn IRNode>]) -> Ret<Vec<u8>> {
    let mut buf = Vec::new();
    for n in nodes {
        n.codegen_into(&mut buf)?;
    }
    Ok(buf)
}

/// The submit-time burn-in prologue (§3.2.6): packed argv as a bytecode prefix.
pub fn burn_prologue(args: &[Value], params: &[(String, vm::ValueTy)]) -> Ret<Vec<u8>> {
    let mut nodes: Vec<Box<dyn IRNode>> = Vec::new();
    match args.len() {
        0 => nodes.push(vir::push_nil()),
        1 => {
            value_ir_nodes(&args[0], &mut nodes)?;
            if let Some((_, ty)) = params.first() {
                emit_declared_cast(&mut nodes, *ty);
            }
        }
        n => {
            for (i, a) in args.iter().enumerate() {
                value_ir_nodes(a, &mut nodes)?;
                if let Some((_, ty)) = params.get(i) {
                    emit_declared_cast(&mut nodes, *ty);
                }
            }
            nodes.push(vir::push_num(n as u128));
            nodes.push(vir::push_inst(Bytecode::PACKTUPLE));
        }
    }
    codegen_nodes(&nodes)
}
