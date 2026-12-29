//! Serve diamond work requests and submit solutions.

use super::{
    busy, enabled, hash, result, wait, Arc, DiamondRound, HacdMint, MainnetNode, RelayOutcome,
};
use api::submission_response;
use api_service::{ChainQuery, Query};
use base::types::TxProtocol;
use field::{Address, DiamondNumber};
use miner::{DiamondMiner, DiamondWork};
use protocol::mainnet::hacd::custom_message_present;
use serde_json::{json, Value};
use server::http::{Output, Routes};
use sys::{errf, Ret, ToHex};

fn diamond_task(service: &DiamondMiner, work: DiamondWork) -> Value {
    json!({
        "bid_address":service.bid_address().to_readable(),
        "reward_address":work.reward.to_readable(),
        "number":work.round.number.uint(),
        "prev_hash":work.round.prev_hash.as_ref().to_hex(),
        "custom_message_required":custom_message_present(work.round.number)
    })
}

fn submit_diamond(service: &DiamondMiner, q: &Query, body: &[u8]) -> Ret<Output> {
    let data = api::wire(q, body)?;
    let mint: HacdMint = field::decode_exact(
        &data,
        mainnet::params::address_policy().context(),
        |_, _| errf!("diamond mint action trailing bytes"),
    )?;
    let name = mint.d.diamond.to_readable();
    let number = mint.d.number.uint();
    let unit = q.unit()?;
    result(service.submit_mint(mint), |bid| {
        let v = json!({"tx_id":bid.tx.id().as_ref().to_hex(),"fee":bid.tx.tx().fee().to_unit_string(unit),
                     "name":name,"number":number});
        submission_response(
            v,
            bid.submission.stored,
            bid.relay == Some(RelayOutcome::Queued),
        )
    })
}

pub(super) fn register(
    routes: &mut Routes,
    node: &MainnetNode,
    miner: Option<Arc<DiamondMiner>>,
) -> impl Fn() -> usize + Send + Sync + 'static {
    let service = miner.clone();
    routes.register("/diamondminer/init", false, move |_, _| {
        let service = enabled(&service)?;
        result(service.work(), |work| {
            Ok(match work {
                Some(w) => Output::Json(diamond_task(service, w)),
                None => busy("diamond work temporarily unavailable"),
            })
        })
    });
    let service = miner.clone();
    routes.submit("/submit/diamondminer/success", true, move |params, body| {
        submit_diamond(enabled(&service)?, &Query(params), &body)
    });
    let reader = node.node.reader().clone();
    routes.long_poll("/diamondminer/notice", move |params| {
        let service = enabled(&miner)?.clone();
        let q = Query(params);
        let number = q
            .parse("number")?
            .and_then(DiamondNumber::from_checked)
            .filter(|n| n.uint() > 0)
            .ok_or_else(|| errf!("invalid diamond number"))?;
        let prev_hash = hash(q.required("prev_hash")?, false)?;
        let reward = q
            .get("reward_address")
            .map(|text| Address::from_readable(text, mainnet::params::address_policy().context()))
            .transpose()?
            .unwrap_or_else(|| service.reward());
        let work = DiamondWork {
            round: DiamondRound { number, prev_hash },
            reward,
        };
        let reader = reader.clone();
        let mut checked = None;
        Ok((wait(&q)?, move |expired: bool| {
            // A round can change only with the selected head, including a reorg.
            let tip = reader.head()?;
            if !expired && checked == Some(tip) {
                return Ok(None);
            }
            let Some(current) = service.work()? else {
                return Ok(expired.then(|| busy("diamond work temporarily unavailable")));
            };
            if !expired && current == work {
                checked = Some(tip);
                return Ok(None);
            }
            let mut v = diamond_task(&service, current);
            v["changed"] = json!(work != current);
            Ok(Some(Output::Json(v)))
        }))
    })
}
