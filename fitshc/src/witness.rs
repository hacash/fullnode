//! One witness encoding for `test.unlock` and `fitshc unlock --witness`.
//!
//! Each scalar is the field encoding of a FitSH `Value` (type tag plus
//! payload). A list encodes its items in order. No value, or `nil`, is an
//! empty witness. Bare integers take the same natural width as a FitSH
//! literal (`12` is `u8`, `1000` is `u16`).

use field::Encode;
use vm::Value;

/// Encode one witness argument. A list encodes each item; anything else
/// encodes as a single scalar.
pub fn encode_witness(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    push_witness(&mut out, value)?;
    Ok(out)
}

fn push_witness(out: &mut Vec<u8>, value: &Value) -> Result<(), String> {
    match value {
        Value::Nil => Ok(()),
        Value::Compo(c) if c.is_list() => {
            let list = c.list_ref().map_err(|e| format!("witness list: {e}"))?;
            for item in list.iter() {
                push_witness(out, item)?;
            }
            Ok(())
        }
        Value::Tuple(_) | Value::Handle(_) | Value::Compo(_) => {
            Err("witness must be a scalar (bool, integer, bytes, address) or a list of them".into())
        }
        other => {
            out.extend_from_slice(&other.encode());
            Ok(())
        }
    }
}

/// Parse a witness literal: comma-separated FitSH scalars.
/// `0x` bytes, `true`/`false`, an integer with an optional `u8`…`u128`
/// suffix, or a readable address.
pub fn parse_witness_text(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("witness has an empty item".into());
        }
        let value = parse_witness_item(part)?;
        push_witness(&mut out, &value)?;
    }
    Ok(out)
}

fn parse_witness_item(text: &str) -> Result<Value, String> {
    if text == "true" {
        return Ok(Value::Bool(true));
    }
    if text == "false" {
        return Ok(Value::Bool(false));
    }
    if let Some(hexpart) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        let bytes = if hexpart.is_empty() {
            Vec::new()
        } else {
            hex::decode(hexpart).map_err(|e| format!("witness bytes '{text}': {e}"))?
        };
        return Ok(Value::Bytes(bytes));
    }
    if let Some((digits, width)) = split_uint_suffix(text) {
        let n: u128 = digits
            .parse()
            .map_err(|_| format!("witness integer '{text}' does not fit u128"))?;
        return uint_value(n, width).map_err(|e| format!("witness integer '{text}': {e}"));
    }
    field::Address::from_readable(text)
        .map(Value::Address)
        .map_err(|e| format!("witness '{text}' is not a value FitSH can encode: {e}"))
}

fn split_uint_suffix(text: &str) -> Option<(&str, Option<&str>)> {
    let digits = text.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let (num, suffix) = text.split_at(digits);
    if suffix.is_empty() {
        return Some((num, None));
    }
    matches!(suffix, "u8" | "u16" | "u32" | "u64" | "u128").then_some((num, Some(suffix)))
}

fn uint_value(n: u128, width: Option<&str>) -> Result<Value, String> {
    let width = width.unwrap_or(match n {
        n if n <= u8::MAX as u128 => "u8",
        n if n <= u16::MAX as u128 => "u16",
        n if n <= u32::MAX as u128 => "u32",
        n if n <= u64::MAX as u128 => "u64",
        _ => "u128",
    });
    let fits = |max: u128| n <= max;
    match width {
        "u8" if fits(u8::MAX as u128) => Ok(Value::U8(n as u8)),
        "u16" if fits(u16::MAX as u128) => Ok(Value::U16(n as u16)),
        "u32" if fits(u32::MAX as u128) => Ok(Value::U32(n as u32)),
        "u64" if fits(u64::MAX as u128) => Ok(Value::U64(n as u64)),
        "u128" => Ok(Value::U128(n)),
        other => Err(format!("{n} does not fit {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use field::Encode;

    #[test]
    fn bare_integer_uses_the_fitsh_natural_width() {
        assert_eq!(parse_witness_text("12").unwrap(), Value::U8(12).encode());
        assert_eq!(
            parse_witness_text("1000").unwrap(),
            Value::U16(1000).encode()
        );
        assert_eq!(
            parse_witness_text("12u64").unwrap(),
            Value::U64(12).encode()
        );
    }

    #[test]
    fn bytes_bool_and_list_share_one_encoding() {
        let raw = parse_witness_text("0xabcd,true").unwrap();
        let mut expect = Value::Bytes(hex::decode("abcd").unwrap()).encode();
        expect.extend(Value::Bool(true).encode());
        assert_eq!(raw, expect);
        assert!(parse_witness_text("").unwrap().is_empty());
        assert!(parse_witness_text("300u8").is_err());
    }
}
