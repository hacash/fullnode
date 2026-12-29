use field::Address;
use hvm::contract_vm::ContractMainCallLeg;
use serde_json::{json, Value};
use sys::{errf, Ret, ToHex};
use vmwire::rt::{calc_func_sign, Value as VmValue, MAX_FUNC_PARAM_LEN};

pub fn hex(input: &str) -> Ret<Vec<u8>> {
    let s = input.trim_prefix("0x");
    sys::bytes_from_hex(s.as_bytes(), s.len() / 2)
}

pub(super) fn scalar(input: &str, policy: &chain_policy::ChainPolicy) -> Ret<VmValue> {
    if input.trim() == "nil" {
        return Ok(VmValue::Nil);
    }
    let (raw, ty) = input
        .split_once(':')
        .ok_or_else(|| errf!("expected value:type"))?;
    let raw = raw.trim();
    macro_rules! parse {
        ($t:ident) => {
            VmValue::$t(raw.parse().map_err(|_| errf!("invalid {ty} value"))?)
        };
    }
    Ok(match ty.trim() {
        "nil" if raw.is_empty() || raw == "nil" => VmValue::Nil,
        "bool" => parse!(Bool),
        "u8" => parse!(U8),
        "u16" => parse!(U16),
        "u32" => parse!(U32),
        "u64" => parse!(U64),
        "u128" => parse!(U128),
        "address" => VmValue::Address(Address::from_readable(raw, policy.context())?),
        "bytes" => VmValue::Bytes(hex(raw)?),
        _ => return Err(errf!("unsupported argument type {ty}")),
    })
}

pub(super) fn typed(v: &VmValue) -> Ret<Value> {
    use VmValue::*;
    let mut ty = v.ty().name();
    let data = match v {
        Nil => Value::Null,
        Bool(v) => json!(v),
        U8(v) => json!(v),
        U16(v) => json!(v),
        U32(v) => json!(v),
        U64(v) => json!(v.to_string()),
        U128(v) => json!(v.to_string()),
        Bytes(v) => json!(v.to_hex()),
        Address(v) => json!(v.to_readable()),
        Tuple(v) => Value::Array(v.as_slice().iter().map(typed).collect::<Ret<_>>()?),
        Compo(v) if v.is_list() => {
            ty = "list";
            Value::Array(v.with_list(|list| Ok(list.iter().map(typed).collect::<Ret<_>>()))??)
        }
        Compo(v) => {
            ty = "map";
            Value::Object(v.with_map(|map| {
                Ok(map
                    .iter()
                    .map(|(k, v)| Ok((k.to_hex(), typed(v)?)))
                    .collect::<Ret<_>>())
            })??)
        }
        Handle(_) => return Err(errf!("cannot return VM handle")),
    };
    Ok(json!({"type":ty,"value":data}))
}

// The synthetic transaction places the caller at index 0 and the callee at 1.
pub(super) fn call_code(
    function: &str,
    params: &str,
    policy: &chain_policy::ChainPolicy,
) -> Ret<ContractMainCallLeg> {
    let function = function.trim();
    if function.is_empty() {
        return Err(errf!("empty function"));
    }
    let sign = if function.starts_with("0x") {
        vmwire::rt::checked_func_sign(&hex(function)?)?
    } else {
        calc_func_sign(function)
    };
    let args = params
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(MAX_FUNC_PARAM_LEN + 1)
        .map(|s| scalar(s, policy))
        .collect::<Ret<Vec<_>>>()?;
    hvm::contract::call::external_call(1, sign, &args)
}
