use super::inscription::inscription;
use mainnet::receipt::{self as r, MainnetEvent};
use mainnet::{MainnetAction, MainnetChain};
use serde_json::{json, Value};
use sys::{Ret, ToHex};

pub(super) const PROFILE: api::EventProfile<MainnetChain> = api::EventProfile {
    address_fields: &["left", "right", "from_owner", "to_owner", "issuer", "miner"],
    features: &[
        ("maincall_return", r::MAINCALL_RETURN),
        ("contract_log", r::CONTRACT_LOG),
        ("diamond_mint", r::DIAMOND_MINT),
        ("inscription", r::INSCRIPTION),
        ("channel", r::CHANNEL),
        ("asset_create", r::ASSET_CREATE),
    ],
    extension: decode,
    log: |log| hvm_api::log_json(log, &mainnet::params::address_policy()),
};

fn decode(
    id: base::receipt::EventKind,
    data: &[u8],
    unit: &str,
    action: Option<&MainnetAction>,
) -> Ret<Option<Value>> {
    use base::action::ActionConf;
    let policy = mainnet::params::address_policy();
    let Some(event) = MainnetEvent::decode_event(id, data, policy.context())? else {
        return hvm_api::receipt_event(id, data, &policy);
    };
    let kind = id.code;
    let action = action.filter(|a| a.kind() == kind);
    use MainnetEvent::*;
    let mut fields = match event {
        ChannelOpened(e) => {
            json!({"type":"channel_open","reuse_version":e.reuse_version.uint()})
        }
        ChannelClosed(e) => json!({
            "type":"channel_close","reuse_version":e.reuse_version.uint(),
            "left":e.left.to_readable(),"left_locked":e.left_locked.to_unit_string(unit),
            "left_paid":e.left_paid.to_unit_string(unit),"left_sat":e.left_sat.uint().to_string(),
            "right":e.right.to_readable(),"right_locked":e.right_locked.to_unit_string(unit),
            "right_paid":e.right_paid.to_unit_string(unit),"right_sat":e.right_sat.uint().to_string(),
            "interest_238":e.interest_238.uint().to_string()
        }),
        DiamondMinted(e) => {
            json!({"type":"diamond_mint","average_bid_burn":e.average_bid_burn.uint(),"life_gene":e.life_gene.as_ref().to_hex()})
        }
        AssetCreated => json!({"type":"asset_create"}),
        InscriptionPush => json!({"type":"inscription_push"}),
        InscriptionClean(e) => json!({"type":"inscription_clean","removed":e.removed.uint()}),
        InscriptionEdit(e) => json!({
            "type":"inscription_edit","payer":e.payer.to_readable(),"owner":e.owner.to_readable(),
            "cost":e.cost.to_unit_string(unit),"diamond":e.diamond.to_readable(),
            "index":e.index.uint(),"inscription":inscription(&e.inscription)
        }),
        InscriptionMove(e) => {
            json!({"type":"inscription_move","from_owner":e.from_owner.to_readable(),"to_owner":e.to_owner.to_readable(),"target_index":e.target_index.uint(),"inscription":inscription(&e.inscription)})
        }
        InscriptionDrop(e) => json!({"type":"inscription_drop","owner":e.owner.to_readable()}),
    };
    match action {
        Some(MainnetAction::ChannelOpen(a)) => {
            fields["left"] = json!(a.left_bill.address.to_readable());
            fields["right"] = json!(a.right_bill.address.to_readable());
        }
        Some(MainnetAction::HacdMint(a)) => fields["miner"] = json!(a.d.address.to_readable()),
        Some(MainnetAction::AssetCreate(a)) => {
            fields["issuer"] = json!(a.metadata.issuer.to_readable())
        }
        _ => {}
    }
    fields["kind"] = json!(kind);
    if let Some(action) = action {
        fields["action"] = api::action_json(action)?;
    }
    Ok(Some(fields))
}
