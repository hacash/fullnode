//! Calculate pools statistics from a single canonical view.

use super::hashrate::intro;
use super::Head;
use base::types::TxProtocol;
use field::Decode;
use mainnet::params;
use serde_json::{json, Value};
use server::http::Output;
use std::collections::BTreeMap;
use std::sync::Mutex;
use sys::Ret;

/// One cache per node. Serialize misses so concurrent callers share a scan.
#[derive(Default)]
pub struct Pools(Mutex<Option<(field::Hash, Value)>>);

impl Pools {
    pub fn get(&self, hash: field::Hash, build: impl FnOnce() -> Ret<Value>) -> Ret<Output> {
        let mut slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((key, value)) = &*slot {
            if *key == hash {
                return Ok(Output::Json(value.clone()));
            }
        }
        let value = build()?;
        *slot = Some((hash, value.clone()));
        Ok(Output::Json(value))
    }
    pub(super) fn query(&self, head: &Head<'_>) -> Ret<Output> {
        self.get(head.tip().block_hash, || calculate(head))
    }
}

fn calculate(head: &Head<'_>) -> Ret<Value> {
    let height = head.tip().height;
    let periods = [1, 7, 30].map(|d| d * (86_400 / params::EACH_BLOCK_TARGET_TIME));
    let mut counts = BTreeMap::new();
    for h in height.saturating_sub(periods[2] - 1).max(1)..=height {
        let (_, bytes) = intro(head, h)?;
        let (coin, _) = mainnet::CoinbaseTx::decode(
            bytes.as_ref(),
            mainnet::params::address_policy().context(),
        )?;
        let address = coin.author().unwrap_or_else(|| coin.main()).to_readable();
        let name = coin
            .block_message()
            .map(|m| sys::left_readable_string(m.as_ref()))
            .unwrap_or_default();
        let count = counts.entry((name, address)).or_insert([0u64; 3]);
        for (i, window) in periods.iter().enumerate() {
            if height - h < *window {
                count[i] += 1;
            }
        }
    }
    let mut result = Vec::new();
    for (i, key) in ["1d", "7d", "30d"].iter().enumerate() {
        let mut ranks = counts.iter().filter(|(_, n)| n[i] > 0).collect::<Vec<_>>();
        ranks.sort_by(|a, b| b.1[i].cmp(&a.1[i]).then_with(|| a.0.cmp(b.0)));
        let list = ranks
            .into_iter()
            .take(7)
            .map(|((name, miner), n)| json!({"name":name,"miner":miner,"count":n[i]}))
            .collect::<Vec<_>>();
        result.push(
            json!({"key":key,"blocks":periods[i],"total":height.min(periods[i]),"list":list}),
        );
    }
    Ok(json!({"latest_height":height,"periods":result}))
}
