//! `fitshc deploy` pricing. The compiler does not estimate storage fees.
//!
//! * `protocol_cost` is the action amount.
//! * `periods` selects a tier the node currently offers (`periods` or `p_max`).
//! * Neither asks the node for the price that can be included now.

use field::Amount;

/// The storage-fee quote returned by `GET /query/contract/storage_fee`.
#[derive(Debug, Clone)]
pub struct NodeQuote {
    pub periods: u64,
    pub p_max: u64,
    pub full_u232: u128,
    pub discount_u232: Option<u128>,
    pub next_periods_lo: u64,
    pub next_periods_hi: u64,
    /// Floor fee purity (u232 per billing byte) the quote was priced at.
    pub floor_purity: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceBasis {
    /// Current discount, or full price when the node has no discount tier.
    Quote,
    /// The configured `periods` matched a tier the node offered.
    Periods,
    /// Configured amount, with no quote.
    ProtocolCost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedPrice {
    pub amount: Amount,
    pub basis: PriceBasis,
    /// Periods the amount was priced at. Absent for an explicit `protocol_cost`.
    pub periods: Option<u64>,
    /// `protocol_cost` was set together with `periods`; the periods were not used.
    pub ignored_periods: bool,
    /// Quote amount in u232 before the transaction's own fee purity is applied.
    pub u232: Option<u128>,
}

/// Choose the deploy amount.
///
/// `protocol_cost` wins. `periods` must equal the node's current discount
/// periods or `p_max`. The default uses the discount tier when the node
/// returns one, otherwise the full price.
pub fn select_price(
    quote: Option<&NodeQuote>,
    periods: Option<u64>,
    protocol_cost: Option<Amount>,
) -> Result<SelectedPrice, String> {
    if let Some(amount) = protocol_cost {
        return Ok(SelectedPrice {
            amount,
            basis: PriceBasis::ProtocolCost,
            periods: None,
            ignored_periods: periods.is_some(),
            u232: None,
        });
    }
    let quote = quote.ok_or_else(|| {
        "deploy needs [node] api to quote a storage fee, or [deploy] protocol_cost".to_string()
    })?;
    if let Some(want) = periods {
        if quote.discount_u232.is_some() && want == quote.periods {
            return Ok(SelectedPrice {
                amount: amount_u232(quote.discount_u232.unwrap()),
                basis: PriceBasis::Periods,
                periods: Some(want),
                ignored_periods: false,
                u232: quote.discount_u232,
            });
        }
        if want == quote.p_max {
            return Ok(SelectedPrice {
                amount: amount_u232(quote.full_u232),
                basis: PriceBasis::Periods,
                periods: Some(want),
                ignored_periods: false,
                u232: Some(quote.full_u232),
            });
        }
        let discount = if quote.discount_u232.is_some() {
            format!(" and the current discount periods {}", quote.periods)
        } else {
            String::new()
        };
        return Err(format!(
            "node does not offer periods {want} (full price is {} periods{}; \
             next block may move between {} and {})",
            quote.p_max, discount, quote.next_periods_lo, quote.next_periods_hi
        ));
    }
    if let Some(discount) = quote.discount_u232 {
        return Ok(SelectedPrice {
            amount: amount_u232(discount),
            basis: PriceBasis::Quote,
            periods: Some(quote.periods),
            ignored_periods: false,
            u232: Some(discount),
        });
    }
    Ok(SelectedPrice {
        amount: amount_u232(quote.full_u232),
        basis: PriceBasis::Quote,
        periods: Some(quote.p_max),
        ignored_periods: false,
        u232: Some(quote.full_u232),
    })
}

/// Raise a floor-priced quote to this transaction's fee purity.
/// At or below the floor the quote is unchanged.
pub fn scale_u232(quoted: u128, floor_purity: u64, tx_purity: u64) -> u128 {
    if floor_purity == 0 || tx_purity <= floor_purity {
        return quoted;
    }
    let scaled = quoted.saturating_mul(u128::from(tx_purity)) / u128::from(floor_purity);
    base::ceil_pricing_to_settlement(scaled).saturating_mul(base::SETTLEMENT_SCALE)
}

pub fn amount_u232(v: u128) -> Amount {
    Amount::coin_u128(v, base::FEE_PRICING_UNIT)
}

/// Fixed-point round budget for the deploy price in `cmd_deploy`.
///
/// The price changes the transaction's billing size, the billing size
/// changes the type3 fee purity, and the purity rescales the price; one or
/// two rounds settle in practice (IA-DEPLOY-02). The budget bounds the
/// pathological chase without making it an error.
pub const PRICE_SETTLE_ROUNDS: u32 = 4;

/// Settle the deploy price against the transaction that carries it.
///
/// `purity_of` assembles the trial transaction for `cost` and returns its
/// type3 fee purity. Each round rescales `base_u232` by
/// `purity/floor_purity` (see [`scale_u232`]) until the price stops moving
/// or `rounds` is spent. Returns the settled price and, when the LAST round
/// still moved it, the `(price, u232 delta of that round)` pair — the
/// caller turns a pending move into a stderr warning rather than an error:
/// the settled value is still the best available price, and blocking the
/// deploy would help nobody.
pub fn settle_price(
    base_u232: u128,
    floor_purity: u64,
    rounds: u32,
    mut purity_of: impl FnMut(&Amount) -> Result<u64, String>,
) -> Result<(Amount, Option<u128>), String> {
    let mut cost_u232 = base_u232;
    let mut cost = amount_u232(base_u232);
    let mut unsettled: Option<u128> = None;
    for _ in 0..rounds {
        let purity = purity_of(&cost)?;
        let scaled = scale_u232(base_u232, floor_purity, purity);
        if scaled == cost_u232 {
            unsettled = None;
            break;
        }
        unsettled = Some(scaled.abs_diff(cost_u232));
        cost_u232 = scaled;
        cost = amount_u232(scaled);
    }
    Ok((cost, unsettled))
}

pub fn parse_quote(body: &str) -> Result<NodeQuote, String> {
    let doc: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("storage fee response is not JSON: {e}"))?;
    if doc.get("ret").and_then(|v| v.as_i64()) != Some(0) {
        return Err(format!("storage fee query failed: {body}"));
    }
    let periods = json_u64(&doc, "periods")?;
    let p_max = json_u64(&doc, "p_max")?;
    let full_u232 = json_u128_string(&doc, "fee_full_u232")?;
    let discount_u232 = match doc.get("fee_discount_u232") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(parse_u128(s, "fee_discount_u232")?),
        Some(other) => {
            return Err(format!(
                "fee_discount_u232 has an unexpected shape: {other}"
            ));
        }
    };
    Ok(NodeQuote {
        periods,
        p_max,
        full_u232,
        discount_u232,
        next_periods_lo: json_u64(&doc, "next_periods_lo").unwrap_or(periods),
        next_periods_hi: json_u64(&doc, "next_periods_hi").unwrap_or(p_max),
        floor_purity: json_u64(&doc, "fee_purity_floor").unwrap_or(0),
    })
}

fn json_u64(doc: &serde_json::Value, key: &str) -> Result<u64, String> {
    // IA-DEPLOY-04: absent and wrong-typed used to share the `missing`
    // wording; name a type error as a type error.
    let value = doc
        .get(key)
        .ok_or_else(|| format!("storage fee response is missing {key}"))?;
    value
        .as_u64()
        .ok_or_else(|| format!("storage fee response field {key} is not an integer: {value}"))
}

fn json_u128_string(doc: &serde_json::Value, key: &str) -> Result<u128, String> {
    let value = doc
        .get(key)
        .ok_or_else(|| format!("storage fee response is missing {key}"))?;
    let raw = value
        .as_str()
        .ok_or_else(|| format!("storage fee response field {key} is not a string: {value}"))?;
    parse_u128(raw, key)
}

fn parse_u128(raw: &str, key: &str) -> Result<u128, String> {
    raw.parse::<u128>()
        .map_err(|_| format!("{key} is not an integer: {raw}"))
}

/// `GET {api}/query/contract/storage_fee?charge_bytes=N`.
pub fn fetch_quote(api: &str, charge_bytes: u64) -> Result<NodeQuote, String> {
    let url = format!(
        "{}/query/contract/storage_fee?charge_bytes={charge_bytes}",
        api.trim_end_matches('/')
    );
    let body = http_get(&url)?;
    parse_quote(&body).map_err(|e| format!("{url}: {e}"))
}

pub fn http_get(url: &str) -> Result<String, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("deploy quotes use http:// URLs, got {url}"))?;
    let (hostport, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match hostport.split_once(':') {
        Some((host, port)) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("invalid port in {url}"))?;
            (host.to_string(), port)
        }
        None => (hostport.to_string(), 80),
    };
    let path = format!("/{path}");
    let mut stream = std::net::TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("connect {host}:{port}: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    use std::io::{Read, Write};
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    )
    .map_err(|e| format!("write request: {e}"))?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| format!("read response: {e}"))?;
    let text = String::from_utf8_lossy(&buf);
    let (status, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("storage fee response from {url} has no header"))?;
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code != "200" {
        return Err(format!(
            "storage fee query {url} returned HTTP {code}: {body}"
        ));
    }
    Ok(body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quote(discount: bool) -> NodeQuote {
        NodeQuote {
            periods: 10,
            p_max: 10_000,
            full_u232: 10_000,
            discount_u232: discount.then_some(10),
            next_periods_lo: 10,
            next_periods_hi: 20,
            floor_purity: 10,
        }
    }

    #[test]
    fn protocol_cost_overrides_a_configured_period() {
        let cost = Amount::from("1:244").unwrap();
        let selected = select_price(Some(&quote(true)), Some(10), Some(cost.clone())).unwrap();
        assert_eq!(selected.basis, PriceBasis::ProtocolCost);
        assert!(selected.ignored_periods);
        assert_eq!(selected.amount, cost);
    }

    #[test]
    fn configured_period_must_be_a_tier_the_node_offers() {
        let err = select_price(Some(&quote(true)), Some(50), None).unwrap_err();
        assert!(err.contains("does not offer periods 50"), "{err}");
        let selected = select_price(Some(&quote(true)), Some(10), None).unwrap();
        assert_eq!(selected.basis, PriceBasis::Periods);
        assert_eq!(selected.periods, Some(10));
        let full = select_price(Some(&quote(true)), Some(10_000), None).unwrap();
        assert_eq!(full.amount, amount_u232(10_000));
    }

    #[test]
    fn default_quote_uses_the_discount_tier() {
        let selected = select_price(Some(&quote(true)), None, None).unwrap();
        assert_eq!(selected.basis, PriceBasis::Quote);
        assert_eq!(selected.periods, Some(10));
        assert_eq!(selected.amount, amount_u232(10));
        let full = select_price(Some(&quote(false)), None, None).unwrap();
        assert_eq!(full.periods, Some(10_000));
    }

    #[test]
    fn parses_a_storage_fee_document() {
        let raw = r#"{"ret":0,"periods":10,"p_max":10000,"fee_full_u232":"10000","fee_discount_u232":"10","next_periods_lo":10,"next_periods_hi":20}"#;
        let q = parse_quote(raw).unwrap();
        assert_eq!(q.periods, 10);
        assert_eq!(q.discount_u232, Some(10));
        let raw = r#"{"ret":0,"periods":10000,"p_max":10000,"fee_full_u232":"10000","fee_discount_u232":null}"#;
        let q = parse_quote(raw).unwrap();
        assert_eq!(q.discount_u232, None);
    }

    #[test]
    fn scales_a_floor_quote_up_to_the_transaction_purity() {
        assert_eq!(scale_u232(1_000_000, 10, 10), 1_000_000);
        assert_eq!(scale_u232(1_000_000, 10, 5), 1_000_000);
        let up = scale_u232(1_000_000, 10, 25);
        assert!(up >= 2_500_000, "{up}");
        assert_eq!(up % base::SETTLEMENT_SCALE, 0);
    }

    #[test]
    fn settle_price_reports_a_round_budget_that_never_converges() {
        // IA-DEPLOY-02, synthetic: purity keyed to the amount's encoding
        // width makes the price chase across the 1-byte/2-byte mantissa
        // boundary forever. The loop must spend its budget and hand back
        // the last round's move instead of silently pinning the price.
        let scale = base::SETTLEMENT_SCALE;
        let base = 255 * scale;
        let purity_of = |cost: &Amount| {
            let v = cost.to_unit_u128(base::FEE_PRICING_UNIT).unwrap();
            Ok(if v < 256 * scale {
                100_400u64
            } else {
                99_000u64
            })
        };
        // Trace: 255e6 lifts across the 2-byte boundary to 257e6; from the
        // big side the purity is at-or-below the floor, so scale_u232 hands
        // the quote back unchanged (255e6). The loop alternates and spends
        // its budget on 255e6 with the last move pending.
        let (cost, unsettled) = settle_price(base, 100_000, 4, purity_of).unwrap();
        assert_eq!(
            cost.to_unit_u128(base::FEE_PRICING_UNIT).unwrap(),
            255 * scale
        );
        assert_eq!(unsettled, Some(2 * scale));
    }

    #[test]
    fn settle_price_stops_on_convergence_and_reports_no_pending_move() {
        let scale = base::SETTLEMENT_SCALE;
        let base = 255 * scale;
        // First round lifts the price across the 2-byte encoding boundary;
        // the second round's purity is exactly the one that reproduces it.
        let purity_of = |cost: &Amount| {
            let v = cost.to_unit_u128(base::FEE_PRICING_UNIT).unwrap();
            Ok(if v < 256 * scale {
                1_004_000u64
            } else {
                1_007_843u64
            })
        };
        let (cost, unsettled) = settle_price(base, 1_000_000, 4, purity_of).unwrap();
        assert_eq!(
            cost.to_unit_u128(base::FEE_PRICING_UNIT).unwrap(),
            257 * scale
        );
        assert_eq!(unsettled, None);
    }

    #[test]
    fn quote_field_type_errors_are_reported_as_type_errors() {
        // IA-DEPLOY-04: a wrong-typed field used to carry the same
        // `missing {key}` wording as an absent one, sending debugging in
        // the wrong direction.
        let raw = r#"{"ret":0,"periods":"ten","p_max":10000,"fee_full_u232":"10000"}"#;
        let err = parse_quote(raw).unwrap_err();
        assert!(err.contains("periods is not an integer"), "{err}");
        assert!(err.contains("\"ten\""), "{err}");
        assert!(!err.contains("missing"), "{err}");

        let raw = r#"{"ret":0,"periods":10,"p_max":10000,"fee_full_u232":10000}"#;
        let err = parse_quote(raw).unwrap_err();
        assert!(err.contains("fee_full_u232 is not a string"), "{err}");
        assert!(!err.contains("missing"), "{err}");

        let raw = r#"{"ret":0,"periods":10,"fee_full_u232":"10000"}"#;
        let err = parse_quote(raw).unwrap_err();
        assert!(
            err.contains("storage fee response is missing p_max"),
            "{err}"
        );

        let raw = r#"{"ret":0,"periods":10,"p_max":10000}"#;
        let err = parse_quote(raw).unwrap_err();
        assert!(
            err.contains("storage fee response is missing fee_full_u232"),
            "{err}"
        );
    }
}
