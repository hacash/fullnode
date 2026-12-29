//! Serve block work requests and submit solutions.

use super::{
    base64_encoding, busy, enabled, hash, result, wait, Announcement, Arc, Duration, Instant,
    MainnetNode, ProductionOutcome, HACD_MINT, STANDARD,
};
use api_service::{ChainQuery, Query};
use base64::Engine;
use field::Encode;
use miner::{BlockMiner, BlockSolution, BlockWork, WorkChange};
use serde_json::json;
use server::http::{Output, Routes};
use sys::{errf, Ret, ToHex};

fn pending(q: &Query, work: BlockWork) -> Ret<Output> {
    let base64 = base64_encoding(q)?;
    let encode = |bytes: &[u8]| {
        if base64 {
            STANDARD.encode(bytes)
        } else {
            bytes.to_hex()
        }
    };
    let h = work.header;
    let coin = &work.coinbase;
    let mut v = json!({
        "height":h.height,
        "coinbase_nonce":encode(coin.miner_nonce.as_ref()),
        "block_intro":encode(&h.encode_intro()),
        "target_hash":encode(work.target.as_ref())
    });
    if q.include("detail") {
        v["version"] = json!(h.version);
        v["prev_hash"] = json!(encode(h.prev_hash.as_ref()));
        v["timestamp"] = json!(h.timestamp.value());
        v["tx_count"] = json!(work.transactions.len());
        v["reward_address"] = json!(coin.address.to_readable());
        v["reward"] = json!(coin.reward.to_unit_string(q.unit()?));
        v["difficulty"] = json!(h.difficulty);
    }
    let stuff = q.include("stuff");
    let transactions = q.include("transactions");
    if stuff || transactions {
        let body = encode(&coin.encode());
        if stuff {
            v["coinbase_body"] = json!(body);
            v["merkle_branch"] = json!(work
                .merkle_branch
                .iter()
                .map(|h| encode(h.as_ref()))
                .collect::<Vec<_>>());
        }
        if transactions {
            // The worker's body list includes the issued coinbase at index zero.
            let mut bodies = Vec::with_capacity(work.transactions.len() + 1);
            bodies.push(body);
            bodies.extend(work.transactions.iter().map(|t| encode(t.bytes().as_ref())));
            v["transaction_body_list"] = json!(bodies);
        }
    }
    Ok(Output::Json(v))
}

fn submit_block(miner: &BlockMiner, q: &Query) -> Ret<Output> {
    let solution = BlockSolution {
        height: q.parse("height")?.ok_or_else(|| errf!("missing height"))?,
        block_nonce: q
            .parse("block_nonce")?
            .ok_or_else(|| errf!("missing block_nonce"))?,
        coinbase_nonce: hash(q.required("coinbase_nonce")?, base64_encoding(q)?)?,
    };
    result(miner.submit(solution), |outcome| {
        use ProductionOutcome::*;
        let v = match outcome {
            Canonical {
                block,
                announcement,
                ..
            } => json!({
                "height":block.height,"hash":block.block_hash.as_ref().to_hex(),
                "status":"canonical","relay_queued":announcement==Announcement::Queued
            }),
            Busy => return Ok(busy("production temporarily unavailable")),
            Stale { current, .. } => {
                json!({"ret":1,"status":"stale","refresh":true,"height":current.parent.height,"err":"head changed"})
            }
            Deferred(d) => return Ok(api::deferred(d)),
            AlreadyKnown(block) => {
                json!({"ret":1,"status":"already_known","hash":block.block_hash.as_ref().to_hex(),"err":"block already known"})
            }
            SideBranch { block, .. } => {
                json!({"ret":1,"status":"side_branch","hash":block.block_hash.as_ref().to_hex(),"err":"block on side branch"})
            }
        };
        Ok(Output::Json(v))
    })
}

pub(super) fn register(
    routes: &mut Routes,
    node: Arc<MainnetNode>,
    miner: Option<Arc<BlockMiner>>,
    gate: Option<api::SubmitGate>,
) -> impl Fn() -> usize + Send + Sync + 'static {
    let reader = node.node.reader().clone();
    let service = miner.clone();
    let launched = Instant::now();
    routes.register("/miner/pending", false, move |params, _| {
        let service = enabled(&service)?;
        if !cfg!(debug_assertions)
            && launched.elapsed() < Duration::from_secs(30)
            && node.transactions.pool().first(HACD_MINT)?.is_none()
        {
            return Ok(busy("miner warming up during the first 30 seconds"));
        }
        result(service.work(), |work| match work {
            Some(w) => pending(&Query(params), w),
            None => Ok(busy("block work temporarily unavailable")),
        })
    });
    let service = miner.clone();
    routes.submit("/submit/miner/success", true, move |params, _| {
        if let Some(check) = &gate {
            check()?
        }
        submit_block(enabled(&service)?, &Query(params))
    });
    routes.long_poll("/miner/notice", move |params| {
        let service = enabled(&miner)?.clone();
        let q = Query(params);
        let height = q.parse::<u64>("height")?.unwrap_or(0);
        let nonce = q
            .get("coinbase_nonce")
            .map(|n| hash(n, base64_encoding(&q)?))
            .transpose()?;
        let reader = reader.clone();
        Ok((wait(&q)?, move |expired: bool| {
            let refresh = match nonce {
                Some(n) => match service.wait_change(n, Duration::ZERO)? {
                    WorkChange::Changed => true,
                    WorkChange::Timeout => false,
                    WorkChange::Stopped => return Err(errf!("miner stopped")),
                },
                None => false,
            };
            let tip = reader.head()?;
            let changed = refresh || (height > 0 && tip.height >= height);
            if !changed && !expired {
                return Ok(None);
            }
            Ok(Some(Output::Json(json!({
                "height":tip.height, "hash":tip.block_hash.as_ref().to_hex(), "changed":changed
            }))))
        }))
    })
}
