//! Calculate supply statistics from a single canonical view.

use super::{Head, MintStateRead, RewardTable};
use field::{Amount, UNIT_238};
use serde_json::json;
use server::http::Output;
use sys::Ret;

pub(super) fn supply(
    head: &Head<'_>,
    state: MintStateRead<'_>,
    unit: &str,
    groups: bool,
    fees: Option<api_service::ExactFees>,
) -> Ret<Output> {
    let table = head.params().get_shared::<RewardTable>()?;
    let mainnet::supply::Supply {
        reward,
        exact,
        circulation,
    } = mainnet::supply::calculate(head.tip().height, &table, state.0)?;
    let b = state.get_base_total()?;
    let m = state.get_mint_total()?;
    let hac = |n| Amount::coin_u128(n, UNIT_238).to_unit_string(unit);
    let created = m.dia_insc_push.uint();
    let destroyed = m.dia_insc_drop.uint();
    let mut response = json!({
        "latest_height": head.tip().height,
        "current_circulation": circulation.to_unit_string(unit),
        "block_reward": hac(reward),
        "burned_fee": exact.protocol_burn.to_unit_string(unit),
        "minted_diamond": m.minted_diamond.uint(),
        "burned_diamond_bid": hac(m.hacd_bid_burn_238.uint()),
        "channel_opening": m.opening_channel.uint(),
        "channel_deposit": hac(m.channel_deposit_238.uint()),
        "channel_deposit_sat": m.channel_deposit_sat.uint().to_string(),
        "channel_interest": exact.channel_interest.to_unit_string(unit),
        "channel_open_total": m.channel_open_total.uint(),
        "channel_close_total": m.channel_close_total.uint(),
        "channel_closed_hac_volume": hac(m.channel_closed_hac_volume_238.uint()),
        "created_asset": m.created_asset.uint(),
        "burned_asset_issue": hac(m.asset_issue_burn_238.uint()),
        "burned_legacy_tx_extra9_fee": hac(b.tx_fee_burn90_238.uint()),
        "burned_ast_vm_gas": hac(b.ast_vm_gas_burn_238.uint()),
        "tx_fee_pay_total": hac(b.tx_fee_pay_total_238.uint()),
        "tx_fee_got_total": hac(b.tx_fee_got_total_238.uint()),
        "diamond_engraved": m.diamond_engraved.uint(),
        "burned_diamond_insc": hac(m.diamond_insc_burn_238.uint()),
        "diamond_inscription_created": created,
        "diamond_inscription_destroyed": destroyed,
        "diamond_inscription_live": created.saturating_sub(destroyed),
        "diamond_inscription_clean": m.dia_insc_clean.uint(),
        "diamond_inscription_edit": m.dia_insc_edit.uint(),
        "diamond_inscription_move": m.dia_insc_move.uint(),
        "diamond_inscription_live_diamond": m.dia_insc_live_diamond.uint(),
        "burned_contract_protocol_cost": hac(b.contracts.protocol_cost_burn_238.uint()),
        "contract_deploy_count": b.contracts.deploy_count.uint(),
        "contract_update_count": b.contracts.update_count.uint(),
        "contract_charge_bytes_total": b.contracts.charge_bytes_total.uint().to_string(),
        "burned_miner_precision": exact.miner_precision_burn.to_unit_string(unit),
        "burned_blackhole_hac": exact.blackhole_burn.to_unit_string(unit),
        "blackhole_sat_burn": b.blackhole_sat_burn.uint().to_string(),
        "blackhole_asset_burn_count": b.blackhole_asset_burn_count.uint(),
        "blackhole_hacd_burn_count": b.blackhole_hacd_burn_count.uint(),
        "transferred_bitcoin": 0, "trsbtc_subsidy": 0
    });
    if groups {
        let mut by_group = json!({});
        for (name, value) in response.as_object().unwrap() {
            let group = if name.starts_with("burned_") || name.starts_with("blackhole_") {
                "burn"
            } else if name.starts_with("diamond_") {
                "inscriptions"
            } else if name.starts_with("channel_") {
                "channels"
            } else if name.starts_with("contract_") {
                "contracts"
            } else if name.starts_with("tx_") {
                "fees"
            } else if matches!(name.as_str(), "transferred_bitcoin" | "trsbtc_subsidy") {
                "placeholders"
            } else {
                "issuance"
            };
            by_group[group][name] = value.clone();
        }
        response["unit"] = json!(unit);
        response["groups"] = by_group;
    }
    if let Some(fees) = fees {
        // BaseTotal remains the original per-transaction u238 accounting.
        // The gas charge itself is already settled exactly in that unit.
        response["exact_fees"] = json!({
            "unit": unit,
            "tx_fee_pay_total": fees.paid.to_unit_string(unit),
            "tx_fee_got_total": fees.received.to_unit_string(unit),
            "burned_legacy_tx_extra9_fee": fees.legacy_burn.to_unit_string(unit),
            "burned_ast_vm_gas": hac(b.ast_vm_gas_burn_238.uint()),
        });
    }
    Ok(Output::Json(response))
}
