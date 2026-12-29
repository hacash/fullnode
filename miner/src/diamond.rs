use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use field::{Address, DiamondName, Fixed8, Hash};
use mainnet::production::{DiamondRound, HacdMint};
use node::{HeadChanges, HeadSubscription, HeadWait};
use sys::{errc, Ret};

use crate::{BidReceipt, DiamondBidder, WorkChange};

const BUSY_RETRY: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiamondWork {
    pub round: DiamondRound,
    pub reward: Address,
}

pub struct DiamondMiner {
    bidder: Arc<DiamondBidder>,
    changes: HeadChanges,
    heads: HeadSubscription,
    stopped: AtomicBool,
}

impl DiamondMiner {
    pub fn new(bidder: Arc<DiamondBidder>) -> Ret<Self> {
        let changes = bidder.node().node.head_changes()?;
        let heads = changes.subscribe();
        Ok(Self {
            bidder,
            changes,
            heads,
            stopped: AtomicBool::new(false),
        })
    }

    pub fn bid_address(&self) -> Address {
        self.bidder.address()
    }

    pub fn reward(&self) -> Address {
        self.bidder.reward()
    }

    pub fn work(&self) -> Ret<Option<DiamondWork>> {
        self.ensure_running()?;
        let result = self.bidder.current_round();
        self.ensure_running()?;
        Ok(result?.map(|(_, round)| DiamondWork {
            round,
            reward: self.bidder.reward(),
        }))
    }

    pub fn submit(
        &self,
        work: DiamondWork,
        nonce: Fixed8,
        custom_message: Hash,
    ) -> Ret<BidReceipt> {
        self.submit_proof(work, nonce, custom_message, None)
    }

    /// A remote worker also supplies the claimed name and reward. Never sign
    /// its bytes directly: derive the action locally and check the name.
    pub fn submit_mint(&self, mint: HacdMint) -> Ret<BidReceipt> {
        let d = mint.d;
        let work = DiamondWork {
            round: DiamondRound {
                number: d.number,
                prev_hash: d.prev_hash,
            },
            reward: d.address,
        };
        self.submit_proof(work, d.nonce, d.custom_message, Some(d.diamond))
    }

    fn submit_proof(
        &self,
        work: DiamondWork,
        nonce: Fixed8,
        custom_message: Hash,
        name: Option<DiamondName>,
    ) -> Ret<BidReceipt> {
        let Some(current) = self.work()? else {
            return Err(errc(
                "miner_busy",
                "diamond round is temporarily unavailable",
            ));
        };
        if current != work {
            return Err(errc(
                "miner_stale_work",
                "diamond work is no longer current",
            ));
        }
        let mint = work.round.mint(work.reward, nonce, custom_message)?;
        if name.is_some_and(|claimed| claimed != mint.d.diamond) {
            return Err(errc(
                "miner_invalid_diamond",
                "diamond name does not match proof",
            ));
        }
        self.ensure_running()?;
        self.bidder.place(work.round, mint)
    }

    pub fn wait_change(&self, work: DiamondWork, timeout: Duration) -> Ret<WorkChange> {
        let started = Instant::now();
        loop {
            if self.is_stopped() {
                return Ok(WorkChange::Stopped);
            }

            // Sample the notification before reading the round, so a head
            // published during an unavailable read still wakes the wait.
            let observed_epoch = self.changes.latest().map_or(0, |head| head.head_epoch);
            let current = self.bidder.current_round();
            if self.is_stopped() {
                return Ok(WorkChange::Stopped);
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            let (epoch, wait) = match current? {
                Some((head, round)) => {
                    if work.round != round || work.reward != self.bidder.reward() {
                        return Ok(WorkChange::Changed);
                    }
                    (head.head_epoch, remaining)
                }
                None => (observed_epoch, remaining.min(BUSY_RETRY)),
            };
            if remaining.is_zero() {
                return Ok(WorkChange::Timeout);
            }
            if self.heads.wait_after(epoch, wait) == HeadWait::Closed {
                return Ok(WorkChange::Stopped);
            }
        }
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.heads.close();
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    fn ensure_running(&self) -> Ret<()> {
        if self.is_stopped() {
            return Err(errc("miner_stopped", "mining service is stopping"));
        }
        Ok(())
    }
}
