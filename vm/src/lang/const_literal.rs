#[derive(Clone)]
pub struct ConstLiteral {
    pub node: Box<dyn IRNode>,
    pub display: String,
}

pub fn parse_const_value_ty(token: &Token) -> Option<ValueTy> {
    match token {
        Token::Keyword(KwTy::Bool) => Some(ValueTy::Bool),
        Token::Keyword(KwTy::U8) => Some(ValueTy::U8),
        Token::Keyword(KwTy::U16) => Some(ValueTy::U16),
        Token::Keyword(KwTy::U32) => Some(ValueTy::U32),
        Token::Keyword(KwTy::U64) => Some(ValueTy::U64),
        Token::Keyword(KwTy::U128) => Some(ValueTy::U128),
        Token::Keyword(KwTy::Bytes) => Some(ValueTy::Bytes),
        Token::Keyword(KwTy::Address) => Some(ValueTy::Address),
        _ => None,
    }
}

/// §3.1 / D5 same-cluster conversion domain for scalar `const` values
/// (aligned 1-to-1 with runtime `Value::cast_param`):
/// - same type `T -> T` (including `Bool -> Bool`)
/// - `uint <-> uint` (all widths `U8..=U128`; narrowing range-checked separately)
/// - `Address <-> Bytes` (21-byte + supported-version validated separately)
///
/// Cross-cluster pairs (`Bool <-> uint`, `Bool <-> Bytes/Address`,
/// `uint <-> Bytes/Address`, `Nil <-> anything else`) are rejected at compile time.
pub fn is_const_same_cluster(src: ValueTy, dst: ValueTy) -> bool {
    src == dst
        || (src.is_uint() && dst.is_uint())
        || matches!(
            (src, dst),
            (ValueTy::Address, ValueTy::Bytes) | (ValueTy::Bytes, ValueTy::Address)
        )
}

fn check_const_uint_overflow(n: u128, target_ty: ValueTy) -> Rerr {
    match target_ty {
        ValueTy::U8 if n > u8::MAX as u128 => {
            errf!("integer {} overflows u8 (max: {})", n, u8::MAX)
        }
        ValueTy::U16 if n > u16::MAX as u128 => {
            errf!("integer {} overflows u16 (max: {})", n, u16::MAX)
        }
        ValueTy::U32 if n > u32::MAX as u128 => {
            errf!("integer {} overflows u32 (max: {})", n, u32::MAX)
        }
        ValueTy::U64 if n > u64::MAX as u128 => {
            errf!("integer {} overflows u64 (max: {})", n, u64::MAX)
        }
        _ => Ok(()),
    }
}

fn format_const_value_for_err(v: &crate::value::Value) -> String {
    use crate::value::Value;
    match v {
        Value::Nil => "nil".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::U8(n) => n.to_string(),
        Value::U16(n) => n.to_string(),
        Value::U32(n) => n.to_string(),
        Value::U64(n) => n.to_string(),
        Value::U128(n) => n.to_string(),
        Value::Address(a) => a.to_readable(),
        Value::Bytes(b) => match String::from_utf8(b.clone()) {
            Ok(s) if !s.is_empty() && s.bytes().all(|c| (0x20..=0x7E).contains(&c)) => {
                format!("\"{}\"", s.escape_default())
            }
            _ => format!("0x{}", hex::encode(b)),
        },
        other => format!("{:?}", other),
    }
}

/// Validate a compile-time `const` value against `target_ty` under the
/// §3.1 / §3.3 / D5 same-cluster domain + value-range law. Shared by source
/// literals, overrides (`parse_top.rs`), and debug-section consts.
pub fn check_const_value_same_cluster(value: &crate::value::Value, target_ty: ValueTy) -> Rerr {
    let actual_ty = value.ty();
    if !is_const_same_cluster(actual_ty, target_ty) {
        return errf!(
            "const value '{}' (type '{}') is outside the same-cluster domain for '{}' \
             (plan §3.1/§3.3 — no cross-cluster casts like bool->uint); \
             use a matching literal or `as {}` in an expression",
            format_const_value_for_err(value),
            actual_ty.name(),
            target_ty.name(),
            target_ty.name()
        );
    }
    if actual_ty.is_uint() && target_ty.is_uint() {
        let n = value.extract_u128()?;
        check_const_uint_overflow(n, target_ty)?;
    }
    let mut tmp = value.clone();
    tmp.cast_param(target_ty)
        .map_err(|e| sys::Error::fault(e.1))?;
    Ok(())
}

/// Apply the §3.1 / §3.3 / D5 same-cluster check + value-range validation to a
/// const IR node and wrap it with a cast only when its effective output type
/// (`ir_node_effective_ty`) differs from `target_ty`.
///
/// Unified entry point for both source `const` literals and `ConstOverride`s.
pub fn cast_const_node_same_cluster(
    mut node: Box<dyn IRNode>,
    target_ty: ValueTy,
) -> Ret<Box<dyn IRNode>> {
    match target_ty {
        ValueTy::Bool
        | ValueTy::U8
        | ValueTy::U16
        | ValueTy::U32
        | ValueTy::U64
        | ValueTy::U128
        | ValueTy::Bytes
        | ValueTy::Address => {}
        _ => return errf!("const type '{}' is not supported", target_ty.name()),
    }
    if let Some(value) = crate::lang::ir_literal_value(node.as_ref())? {
        check_const_value_same_cluster(&value, target_ty)?;
    }
    if crate::lang::ir_node_effective_ty(node.as_ref()) != Some(target_ty) {
        node = Syntax::build_cast_node(node, target_ty);
    }
    Ok(node)
}

fn const_token_to_node(token: &Token) -> Ret<(Box<dyn IRNode>, String)> {
    match token {
        Token::Integer(n) => Ok((push_num(*n), n.to_string())),
        Token::IntegerWithSuffix(n, kw) => {
            let Some(ty) = parse_const_value_ty(&Token::Keyword(*kw)) else {
                return errf!("const literal type suffix invalid");
            };
            let node = cast_const_node_same_cluster(push_num(*n), ty)?;
            Ok((node, format!("{}{}", n, ty.name())))
        }
        Token::Character(b) => Ok((push_num(*b as u128), format!("'{}'", *b as char))),
        Token::Bytes(bytes) => {
            let node = push_bytes(bytes)?;
            let display = match String::from_utf8(bytes.clone()) {
                Ok(text) => format!("\"{}\"", text.escape_default()),
                Err(_) => format!("0x{}", hex::encode(bytes)),
            };
            Ok((node, display))
        }
        Token::Address(addr) => Ok((push_addr(*addr), addr.to_readable())),
        Token::Keyword(KwTy::True) => Ok((push_inst(Bytecode::PTRUE), "true".to_string())),
        Token::Keyword(KwTy::False) => Ok((push_inst(Bytecode::PFALSE), "false".to_string())),
        _ => errf!("const literal must be integer, bool, bytes, char, or address"),
    }
}

pub fn parse_const_literal(token: Token, explicit_ty: Option<ValueTy>) -> Ret<ConstLiteral> {
    let (mut node, mut display) = const_token_to_node(&token)?;
    if let Some(ty) = explicit_ty {
        node = cast_const_node_same_cluster(node, ty)?;
        display = format!("{} as {}", display, ty.name());
    }
    Ok(ConstLiteral { node, display })
}
