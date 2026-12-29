//! Estimate fees at the execution height of the pending transaction.

use api_service::ChainQuery;
use field::Amount;
use mainnet::MainnetNode;
use protocol::{calc_burn_amount_238, ProtocolParams, FEE_PRICING_UNIT};
use serde_json::json;
use server::http::Routes;
use std::sync::Arc;
use sys::{errf, ToHex};

pub(super) fn register(routes: &mut Routes, node: Arc<MainnetNode>) {
    routes.register("/fee", false, move |params, _| {
        let q = api_service::Query(params);
        // The canonical reader checks the epoch again after this closure. This
        // also covers the nested fee sample lookup, including same-height reorgs.
        let (avg, tip, floor) = node.node.reader().read_canonical(|head, _| {
            let tip = head.tip();
            let params = head.params().get_shared::<ProtocolParams>()?;
            Ok((
                node.average_fee_purity()?,
                tip,
                params.floor_fee_purity_at(tip.height + 1),
            ))
        })?;
        let unit = q.unit()?;
        let ty = q.parse::<u8>("tx_type")?.unwrap_or(2);
        if !mainnet_tx::is_user_tx_type(ty) {
            return Err(errf!("expected tx_type 2 or 3"));
        }
        let minimum = node.transactions.minimum_fee_purity();
        let quote_purity = avg.max(minimum);
        let mut v = json!({
            "head_height":tip.height,"head_hash":tip.block_hash.as_ref().to_hex(),
            "purity":avg.to_string(),
            "minimum":minimum.to_string(),
            "quote_purity":quote_purity.to_string(),
            "purity_unit":FEE_PRICING_UNIT
        });
        let extra = q.flag("extra9")?;
        let quote = if let Some(bytes @ 1..) = q.parse::<u64>("consumption")? {
            let fee =
                (u128::from(quote_purity) * u128::from(bytes)).div_ceil(protocol::SETTLEMENT_SCALE);
            let mut amount = if fee == 0 {
                Amount::zhu(1)
            } else {
                Amount::coin_u128(fee, protocol::GAS_SETTLEMENT_UNIT)
            };
            // Only legacy transactions lose 90% of their envelope fee.
            if ty == 2 && extra {
                amount = amount.dist_mul(10)?;
            }
            v["feasible"] = json!(amount.to_unit_string(unit));
            Some((bytes, amount))
        } else {
            None
        };
        if let Some(gas) = q.parse::<i64>("gas_charged")? {
            if ty != 3 || gas < 0 {
                return Err(errf!("gas_charged requires type 3 and a nonnegative value"));
            }
            let height = tip.height + 1;
            // Gas already includes per-action multipliers.
            let burn = if gas == 0 || (quote.is_none() && quote_purity == 0 && floor == 0) {
                Amount::zero()
            } else {
                let (raw_fee, purity_size) = match quote {
                    Some((bytes, amount)) => (amount.to_unit_u128(FEE_PRICING_UNIT)?, bytes),
                    None => (u128::from(quote_purity), 1),
                };
                let floor_fee = u128::from(floor) * u128::from(purity_size);
                let purity_fee = i128::try_from(raw_fee.max(floor_fee))
                    .map_err(|_| errf!("tx gas price invalid"))?;
                calc_burn_amount_238(gas, purity_fee, i128::from(purity_size))?
            };
            v["gas_fee"] = json!(burn.to_unit_string(unit));
            v["gas_purity_floor"] = json!(floor.to_string());
            v["execution_height"] = json!(height);
        }
        Ok(server::http::Output::Json(v))
    });
}
