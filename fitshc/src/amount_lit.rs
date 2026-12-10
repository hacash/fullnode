//! CLI/config amount literals for fitshc.
//!
//! Accepts both the legacy `field::Amount::from` spellings (`1:248`, plain
//! mei / `1.5`) and the unit-face forms used by FitSH source (`1hac`,
//! `1h248`, `1zhu`, …). Every fee / HAC payment entry point should call
//! [`parse_amount_lit`] so CLI flags and `fitsh.toml` share one grammar.

use field::{Amount, UNIT_AI, UNIT_MEI, UNIT_MIAO, UNIT_SHUO, UNIT_ZHU};

/// T9 shared amount text parser (alias kept for the plan name).
pub fn parse_amount_text(raw: &str) -> Result<Amount, String> {
    parse_amount_lit(raw)
}

/// Parse a HAC amount for CLI flags, `fitsh.toml`, `state.json`, and lock
/// setting-line amount text (read-wide: `Nhac` / `h<N>` / `N:U`).
///
/// Order: unit-face / exponent-face first (`1hac`, `1h248`), then the
/// legacy `Amount::from` forms (`1:248`, mei decimals). Lock **writes** stay
/// fin `N:U` via [`crate::runner::render_amount`].
pub fn parse_amount_lit(raw: &str) -> Result<Amount, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("amount is empty".into());
    }
    if let Some((mantissa, unit_exp)) = match_amount_unit_face(s) {
        return Amount::from(&format!("{mantissa}:{unit_exp}"))
            .map_err(|e| format!("amount '{raw}' is invalid: {e}"));
    }
    Amount::from(s).map_err(|e| format!("amount '{raw}' is invalid: {e}"))
}

/// Mirror of `vm::lang::tokenizer::Tokenizer::match_amount_unit_face`:
/// `<mantissa><unit>` (hac/mei/zhu/shuo/ai/miao) and `<mantissa>h<N>`.
fn match_amount_unit_face(s: &str) -> Option<(String, String)> {
    const UNITS: [(&str, u8); 6] = [
        ("hac", UNIT_MEI),
        ("mei", UNIT_MEI),
        ("zhu", UNIT_ZHU),
        ("shuo", UNIT_SHUO),
        ("ai", UNIT_AI),
        ("miao", UNIT_MIAO),
    ];
    let decimal_mantissa = |head: &str| -> Option<String> {
        let digits: String = head.chars().filter(|c| *c != '_').collect();
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            Some(digits)
        } else {
            None
        }
    };
    for (unit, exp) in UNITS {
        if let Some(head) = s.strip_suffix(unit)
            && let Some(mantissa) = decimal_mantissa(head)
        {
            return Some((mantissa, exp.to_string()));
        }
    }
    for (hpos, ch) in s.char_indices() {
        if ch != 'h' {
            continue;
        }
        if let (Some(mantissa), Some(exponent)) = (
            decimal_mantissa(&s[..hpos]),
            s[hpos + 1..]
                .chars()
                .all(|c| c.is_ascii_digit())
                .then(|| s[hpos + 1..].to_string()),
        ) && !exponent.is_empty()
        {
            return Some((mantissa, exponent));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_faces_match_colon_form() {
        use field::Encode;
        let a = parse_amount_lit("1hac").unwrap();
        let b = parse_amount_lit("1:248").unwrap();
        assert_eq!(a.encode(), b.encode());
        let c = parse_amount_lit("1h248").unwrap();
        assert_eq!(a.encode(), c.encode());
        let z = parse_amount_lit("1zhu").unwrap();
        let z2 = parse_amount_lit("1:240").unwrap();
        assert_eq!(z.encode(), z2.encode());
    }

    #[test]
    fn mei_decimal_still_works() {
        assert!(parse_amount_lit("1.5").is_ok());
        assert!(parse_amount_lit("1").is_ok());
    }

    #[test]
    fn junk_is_directed() {
        let err = parse_amount_lit("nope").unwrap_err();
        assert!(err.contains("amount"), "{err}");
    }
}
