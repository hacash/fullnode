//! Calculate hashrate statistics from a single canonical view.

use super::Head;
use api_service::Query;
use base::types::BlockHeader;
use mainnet::params;
use serde_json::{json, Value};
use server::http::Output;
use sys::{errf, Ret, ToHex};

fn rate(hash: &[u8; 32]) -> f64 {
    let target = hash.iter().fold(0.0, |n, b| n * 256.0 + f64::from(*b));
    if target == 0.0 {
        return 0.0;
    }
    2f64.powi(256) / (target + 1.0) / params::EACH_BLOCK_TARGET_TIME as f64
}

fn display(rate: f64) -> Value {
    let mut n = rate;
    let mut prefix = "";
    for unit in ["K", "M", "G", "T", "P", "E", "Z", "Y", "B"] {
        if n < 1000.0 {
            break;
        }
        n /= 1000.0;
        prefix = unit;
    }
    json!({"rate":rate,"unit":"H/s","show":format!("{n:.2}{prefix}H/s")})
}

pub(super) fn intro(head: &Head<'_>, height: u64) -> Ret<(BlockHeader, sys::Bytes)> {
    head.block_intro_at_height(height)?
        .ok_or_else(|| errf!("block {height} unavailable"))
}

fn series(
    head: &Head<'_>,
    heights: impl Iterator<Item = u64>,
    scale: f64,
    scaled: bool,
) -> Ret<Vec<u128>> {
    let mut rates = Vec::new();
    for h in heights {
        let difficulty = intro(head, h)?.0.difficulty;
        rates.push(rate(&mainnet::difficulty_target(difficulty)));
    }
    if scaled && scale > 0.0 {
        return Ok(normalize(&rates, scale));
    }
    let mut rates: Vec<u128> = rates.into_iter().map(|n| n as u128).collect();
    // Preserve legacy truncation before scaling.
    let peak = rates.iter().copied().max().unwrap_or(0);
    if scale > 0.0 && peak > 0 {
        let divisor = peak as f64 / scale;
        for n in &mut rates {
            *n = (*n as f64 / divisor) as u128;
        }
    }
    Ok(rates)
}

pub(super) fn hashrate(head: &Head<'_>, q: &Query) -> Ret<Output> {
    let height = head.tip().height;
    let (header, _) = intro(head, height)?;
    let mut target = mainnet::difficulty_target(header.difficulty);
    let expected = rate(&target);
    let mut realtime = expected;
    if height > 100 {
        let before = intro(head, height - 100)?.0.timestamp.value();
        let seconds = header.timestamp.value().saturating_sub(before) / 100;
        if seconds > 0 {
            realtime = expected * params::EACH_BLOCK_TARGET_TIME as f64 / seconds as f64;
        }
    }
    // Legacy display uses the inclusive upper bound for a zero-padded target.
    if target[31] == 0 && expected > 0.0 {
        for byte in target.iter_mut().rev() {
            let (n, borrow) = byte.overflowing_sub(1);
            *byte = n;
            if !borrow {
                break;
            }
        }
    }
    let mut v = json!({"height":height,"target":display(expected),"realtime":display(realtime)});
    v["target"]["hash"] = json!(target.to_hex());
    v["target"]["difficulty"] = json!(header.difficulty);
    if q.include("intervals") {
        let mut intervals = json!({});
        for (key, days) in [
            ("day", 1),
            ("week", 7),
            ("month", 30),
            ("quarter", 90),
            ("year", 365),
            ("all", 0),
        ] {
            let blocks = if days == 0 {
                height.saturating_sub(1)
            } else {
                days * params::DIFFICULTY_ADJUST_BLOCKS
            };
            if blocks == 0 || blocks >= height {
                continue;
            }
            let before = intro(head, height - blocks)?.0.timestamp.value();
            intervals[key] = json!(header.timestamp.value().saturating_sub(before) / blocks);
        }
        v["interval_seconds"] = intervals;
    }
    if let Some(days) = q.parse::<u64>("days")? {
        let days = days.max(1);
        if days > 500 || days > height {
            return Err(errf!("days exceeds 500 or chain height"));
        }
        let scale = q.parse::<f64>("scale")?.unwrap_or(0.0);
        if !scale.is_finite() || scale < 0.0 || scale > u64::MAX as f64 {
            return Err(errf!("invalid scale"));
        }
        let recent = (0..days)
            .rev()
            .map(|i| height.saturating_sub(i * params::DIFFICULTY_ADJUST_BLOCKS));
        let all = (1..=days).map(|i| i * (height / days));
        let scaled = q.get("precision") == Some("scaled");
        if scaled {
            v["recent_heights"] = json!(recent.clone().collect::<Vec<_>>());
            v["all_heights"] = json!(all.clone().collect::<Vec<_>>());
        }
        v["recent"] =
            serde_json::to_value(series(head, recent, scale, scaled)?).map_err(|e| errf!("{e}"))?;
        v["all"] =
            serde_json::to_value(series(head, all, scale, scaled)?).map_err(|e| errf!("{e}"))?;
    }
    Ok(Output::Json(v))
}

pub fn normalize(rates: &[f64], scale: f64) -> Vec<u128> {
    let peak = rates.iter().copied().fold(0.0, f64::max);
    rates
        .iter()
        .map(|rate| {
            if peak > 0.0 {
                (rate / peak * scale) as u128
            } else {
                0
            }
        })
        .collect()
}
