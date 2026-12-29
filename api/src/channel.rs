use api_service::{ChainQuery, Query};
use chain::ChainReader;
use field::{AddrBalance, Amount, ChannelId, ChannelSto};
use mainnet::MainnetChain;
use protocol::mainnet::{channel::interest::calculate_interest_of_height, state::MintStateRead};
use serde_json::{json, Value};
use server::http::{Output, Routes};
use sys::{Ret, ToHex};

fn detail(id: ChannelId, c: ChannelSto, unit: &str) -> Ret<Output> {
    let funds = |hac: &Amount, sat: u64| json!({"hacash":hac.to_unit_string(unit),"satoshi":sat.to_string()});
    let bill = |b: &AddrBalance| -> Value {
        let mut v = funds(&b.balance.hacash, b.balance.satoshi.uint());
        v["address"] = json!(b.address.to_readable());
        v
    };
    let mut v = json!({
        "id":id.as_ref().to_hex(),"status":c.status.uint(),
        "open_height":c.open_height.uint(),"close_height":c.close_height.uint(),
        "reuse_version":c.reuse_version.uint(),"arbitration_lock":c.arbitration_lock_block.uint(),
        "interest_attribution":c.interest_attribution.uint(),
        "left":bill(&c.left_bill),"right":bill(&c.right_bill)
    });
    if let Some(ch) = c.if_challenging.challenge {
        let left = ch.assert_address_is_left_or_right.is_true();
        let address = if left {
            c.left_bill.address
        } else {
            c.right_bill.address
        };
        let mut assertion = funds(&ch.assert_bill.amount, ch.assert_bill.satoshi.uint());
        assertion["address"] = json!(address.to_readable());
        v["challenging"] = json!({
            "launch_height":ch.challenge_launch_height.uint(),
            "assert_bill_auto_number":ch.assert_bill_auto_number.uint().to_string(),
            "assert_address_is_left":left,"assert_bill":assertion,
            "has_challenge_log":ch.is_have_challenge_log.is_true()
        });
    }
    if let Some(d) = c.if_distribution.closed_distribution {
        let (l, r) = (&d.left_bill, &d.right_bill);
        let (paid_l, paid_r) = calculate_interest_of_height(
            c.close_height.uint(),
            c.open_height.uint(),
            c.interest_attribution,
            &l.hacash,
            &r.hacash,
        )?;
        let split = |a: &Amount, b: &Amount| {
            json!({
                "left":funds(a,l.satoshi.uint()),"right":funds(b,r.satoshi.uint())
            })
        };
        v["distribution"] = split(&l.hacash, &r.hacash);
        v["final_arrival"] = split(&paid_l, &paid_r);
    }
    Ok(Output::Json(v))
}

pub(super) fn register(routes: &mut Routes, reader: ChainReader<MainnetChain>) {
    routes.register("/channel", false, move |params, _| {
        let q = Query(params);
        let id = ChannelId::from(sys::fixed_from_hex(q.required("id")?.as_bytes())?);
        let unit = q.unit()?;
        reader.read_canonical(|_, state| {
            let c = MintStateRead::wrap(state)
                .channel(&id)?
                .ok_or_else(|| sys::errc("not_found", "channel not found"))?;
            detail(id, c, unit)
        })
    });
}
