use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use sys::display::{flush, write, Message};
use sys::ToHex;

use mainnet::{HacashChain, HacashEngine, HacashNode};
use node::transactions::NodeTransactions;

use crate::settings::DisplayConfig;

pub(crate) struct DisplayService {
    subscription: Arc<node::HeadSubscription>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl DisplayService {
    pub(crate) fn start<E: HacashEngine>(
        mainnet: &HacashNode<E>,
        config: &DisplayConfig,
    ) -> sys::Ret<Self> {
        let show_miner_name = config.show_miner_name;
        let reader = mainnet.node.reader().clone();
        let transactions = Arc::clone(&mainnet.transactions);
        let changes = mainnet.node.live_head_changes();
        let mut epoch = changes.latest().map_or(0, |head| head.head_epoch);
        let subscription = Arc::new(changes.subscribe());
        let listener = Arc::clone(&subscription);
        let worker = std::thread::Builder::new()
            .name("block-display".into())
            .spawn(move || {
                while let node::HeadWait::Changed(position) = listener.wait_next(epoch) {
                    epoch = position.head_epoch;
                    display_block(&reader, &transactions, show_miner_name, position);
                }
            })
            .map_err(|error| sys::errf!("failed to start block display: {error}"))?;
        Ok(Self {
            subscription,
            worker: Some(worker),
        })
    }

    pub(crate) fn join(mut self) -> sys::Rerr {
        self.stop();
        self.join_worker()
    }

    fn stop(&self) {
        self.subscription.close();
    }

    fn join_worker(&mut self) -> sys::Rerr {
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| sys::errf!("block display panicked"))?;
        }
        Ok(())
    }
}

impl Drop for DisplayService {
    fn drop(&mut self) {
        self.stop();
        let _ = self.join_worker();
    }
}

fn display_block<E: HacashEngine>(
    reader: &chain::ChainReader<HacashChain<E>>,
    transactions: &NodeTransactions<HacashChain<E>>,
    show_miner_name: bool,
    position: chain::HeadPosition,
) {
    let height = position.parent.height;
    let Ok(Some(block)) = reader.block(Some(height)) else {
        return;
    };
    if block.hash() != position.parent.block_hash {
        return;
    }
    let txs = block.block().header.tx_count.saturating_sub(1);
    let miner = if show_miner_name {
        match block.block().txs.first().map(|tx| tx.tx()) {
            Some(base::types::Transaction::Prelude(coinbase)) => format!(
                "\n[Miner] {} {}",
                coinbase.address.to_readable(),
                sys::left_readable_string(coinbase.message.as_ref()),
            ),
            _ => String::new(),
        }
    } else {
        String::new()
    };
    let mut message = Message::default();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    write!(
        message,
        "{}{miner}",
        block_line(height, block.hash().as_array(), txs, now)
    );
    if height.is_multiple_of(15) {
        let pool = transactions.pool();
        if let (Ok(normal), Ok(diamond)) =
            (pool.count(mainnet::NORMAL), pool.count(mainnet::HACD_MINT))
        {
            write!(message, "\n[TxPool] normal={normal} | diamond={diamond}");
        }
    }
    flush!(message);
}

fn block_line(height: u64, hash: &[u8; 32], txs: u32, now: u64) -> String {
    let (h, m, s) = (now / 3600 % 24, now / 60 % 60, now % 60);
    format!(
        "[Block] {height} ...{}...{} | txs={txs} | {h:02}:{m:02}:{s:02} UTC",
        hash[4..12].to_hex(),
        hash[30..].to_hex()
    )
}

pub(crate) use sys::display::line as status_line;

pub(crate) fn recovery(enabled: bool) -> impl Fn(chain::RecoveryProgress) {
    use chain::RecoveryPhase::*;
    use std::{
        cell::Cell,
        time::{Duration, Instant},
    };
    let progress = sys::display::Progress::default();
    let last = Cell::new(None::<Instant>);
    move |event| {
        if !enabled {
            return;
        }
        let chain::RecoveryProgress {
            phase,
            start,
            height,
            target,
        } = event;
        let label = match phase {
            Rewind => {
                status_line(&format!(
                    "[Chain] Rewinding canonical history from {start} to {target}"
                ));
                return;
            }
            Rebuild => "Rebuild",
            Replay => "Replay",
            Receipts => "Receipts",
        };
        if height != start
            && height != target
            && last
                .get()
                .is_some_and(|at| at.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        last.set(Some(Instant::now()));
        let percent = if target == start {
            100.0
        } else {
            100.0 * height.saturating_sub(start) as f64 / (target - start) as f64
        };
        progress.update(
            height == target,
            format_args!("[{label}] height={height}/{target} ({percent:.2}%) start={start}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_summary_shows_hash_and_utc_time() {
        let hash = std::array::from_fn(|i| i as u8);
        assert_eq!(
            block_line(15, &hash, 3, 86400 + 3723),
            "[Block] 15 ...0405060708090a0b...1e1f | txs=3 | 01:02:03 UTC"
        );
    }
}
