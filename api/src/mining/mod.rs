//! Shared mining parameters, route registration and waiter counts.

mod block;
mod diamond;

use api_service::Query;
use base64::{engine::general_purpose::STANDARD, Engine};
use field::Hash;
use mainnet::{
    production::{DiamondRound, HacdMint},
    MainnetNode, HACD_MINT,
};
use miner::{BlockMiner, DiamondMiner};
use node::{
    network::RelayOutcome,
    production::{Announcement, ProductionOutcome},
};
use serde_json::json;
use server::http::{Output, Routes};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use sys::{errf, Ret};

fn enabled<T>(service: &Option<Arc<T>>) -> Ret<&Arc<T>> {
    service.as_ref().ok_or_else(|| errf!("miner not enabled"))
}

use server::http::retry as busy;

fn result<T>(value: Ret<T>, render: impl FnOnce(T) -> Ret<Output>) -> Ret<Output> {
    match value {
        Ok(v) => render(v),
        Err(e) if e.is("miner_bid_window") => Ok(Output::Json(
            json!({"ret":2,"status":"bid_window","retry":true,"err":e.to_string()}),
        )),
        Err(e)
            if e.is("miner_busy")
                || e.is("miner_stopped")
                || e.is("miner_bid_busy")
                || e.is("miner_bid_limit")
                || chain::codes::is_read_race(&e) =>
        {
            Ok(busy(e))
        }
        Err(e) if e.is("miner_stale_work") || e.is("miner_bid_stale") => Ok(Output::Json(
            json!({"ret":1,"status":"stale","refresh":true,"err":e.to_string()}),
        )),
        Err(e) => Err(e),
    }
}

fn wait(q: &Query) -> Ret<Duration> {
    Ok(Duration::from_secs(
        q.parse::<u64>("wait")?.unwrap_or(45).clamp(1, 300),
    ))
}

fn base64_encoding(q: &Query) -> Ret<bool> {
    match q.get("encoding").unwrap_or("hex") {
        "hex" => Ok(false),
        "base64" => Ok(true),
        _ => Err(errf!("expected hex or base64 encoding")),
    }
}

fn hash(raw: &str, base64: bool) -> Ret<Hash> {
    if !base64 {
        return api_service::hash_from_hex(raw);
    }
    let bytes: [u8; Hash::SIZE] = STANDARD
        .decode(raw)
        .map_err(|_| errf!("invalid base64 hash"))?
        .try_into()
        .map_err(|_| errf!("expected 32-byte hash"))?;
    Ok(Hash::from(bytes))
}

pub(super) fn register(
    routes: &mut Routes,
    node: Arc<MainnetNode>,
    block: Option<Arc<BlockMiner>>,
    diamond: Option<Arc<DiamondMiner>>,
    gate: Option<api::SubmitGate>,
) {
    let block_waiters = block::register(routes, node.clone(), block, gate);
    let diamond_waiters = diamond::register(routes, &node, diamond);
    routes.register("/miner/pending_replay", false, move |_, _| {
        Ok(Output::Json(json!({
            "pending_replay":node.pending_replay_count(),
            "block_waiters":block_waiters(),
            "diamond_waiters":diamond_waiters(),
        })))
    });
}
