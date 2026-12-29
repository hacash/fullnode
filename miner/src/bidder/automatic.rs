//! Manage the automatic bidding thread and wake it on chain head changes.

use super::DiamondBidder;
use node::{HeadSubscription, HeadWait};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use sys::{errc, Rerr, Ret};
use txpool::StoreOutcome;

const BID_INTERVAL: Duration = Duration::from_millis(77);
const BID_WARMUP: Duration = Duration::from_secs(15);

impl DiamondBidder {
    pub fn start(
        self: &Arc<Self>,
        on_failure: impl FnOnce(sys::Error) + Send + 'static,
    ) -> Ret<DiamondAutoBidder> {
        let changes = self.node.transactions.maintained_heads();
        let epoch = changes.latest().map_or(0, |head| head.head_epoch);
        let heads = Arc::new(changes.subscribe());
        if self.auto_running.swap(true, Ordering::AcqRel) {
            return Err(errc(
                "miner_bid_running",
                "automatic diamond bidding is already running",
            ));
        }
        let bidder = Arc::clone(self);
        let listener = Arc::clone(&heads);
        let join = thread::Builder::new()
            .name("diamond-bidder".into())
            .spawn(move || {
                let _running = std::mem::DropGuard::new(&bidder.auto_running, |running| {
                    running.store(false, Ordering::Release);
                });
                let result = catch_unwind(AssertUnwindSafe(|| bidder.run_auto(&listener, epoch)))
                    .unwrap_or_else(|_| {
                        Err(errc(
                            "miner_bid_worker",
                            "automatic diamond bidding panicked",
                        ))
                    });
                if let Err(error) = &result {
                    on_failure(error.clone());
                }
                result
            })
            .map_err(|error| {
                self.auto_running.store(false, Ordering::Release);
                errc("miner_bid_worker", error.to_string())
            })?;
        Ok(DiamondAutoBidder {
            heads,
            join: Some(join),
        })
    }

    fn run_auto(&self, heads: &HeadSubscription, mut epoch: u64) -> Rerr {
        let started = Instant::now();
        loop {
            let remaining = BID_WARMUP.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break;
            }
            match heads.wait_after(epoch, remaining) {
                HeadWait::Closed => return Ok(()),
                HeadWait::Changed(head) => epoch = head.head_epoch,
                HeadWait::Timeout => {}
            }
        }
        loop {
            match heads.wait_after(epoch, Duration::ZERO) {
                HeadWait::Closed => return Ok(()),
                HeadWait::Changed(head) => epoch = head.head_epoch,
                HeadWait::Timeout => {}
            }
            let delay = match self.step() {
                Ok(Some(receipt))
                    if matches!(receipt.submission.stored, StoreOutcome::NotStored(_)) =>
                {
                    Duration::from_secs(1)
                }
                Ok(_) => BID_INTERVAL,
                Err(error) if runtime_error(&error) => return Err(error),
                Err(_) => Duration::from_secs(1),
            };
            match heads.wait_after(epoch, delay) {
                HeadWait::Closed => return Ok(()),
                HeadWait::Changed(head) => epoch = head.head_epoch,
                HeadWait::Timeout => {}
            }
        }
    }
}

fn runtime_error(error: &sys::Error) -> bool {
    node::is_runtime_error(error)
        || [
            "node_failed",
            "txpool_group",
            "miner_bid_lock",
            "miner_clock",
            "chain_height_overflow",
            "mainnet_diamond_number",
            "engine_trial_unavailable",
            sys::codes::MISSING_PARAM_SECTION,
            sys::codes::MISSING_REGISTRY_ENTRY,
        ]
        .iter()
        .any(|code| error.is(code))
}

pub struct DiamondAutoBidder {
    heads: Arc<HeadSubscription>,
    join: Option<JoinHandle<Rerr>>,
}

impl DiamondAutoBidder {
    pub fn stop(&self) {
        self.heads.close();
    }

    pub fn join(mut self) -> Rerr {
        self.stop();
        self.reap()
    }

    fn reap(&mut self) -> Rerr {
        if let Some(join) = self.join.take() {
            join.join()
                .map_err(|_| errc("miner_bid_worker", "automatic diamond bidding panicked"))?
        } else {
            Ok(())
        }
    }
}

impl Drop for DiamondAutoBidder {
    fn drop(&mut self) {
        self.stop();
        if let Err(error) = self.reap() {
            sys::notice!("[DiamondBid] {error}");
        }
    }
}
