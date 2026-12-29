//! [`BlockMiner`] and [`DiamondMiner`] prepare work and submit solutions.
//! [`DiamondBidder`] submits bids. [`DiamondAutoBidder`] follows head changes
//! and applies the configured bidding policy.

use std::time::{SystemTime, UNIX_EPOCH};
use sys::{errc, Ret};

mod bidder;
mod block;
mod diamond;

pub use bidder::{BidConfig, BidReceipt, DiamondAutoBidder, DiamondBidder};
pub use block::{BlockMiner, BlockMinerConfig, BlockSolution, BlockTemplate, BlockWork};
pub use diamond::{DiamondMiner, DiamondWork};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkChange {
    Changed,
    Timeout,
    Stopped,
}

fn unix_now() -> Ret<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|error| errc("miner_clock", error.to_string()))
}

#[cfg(feature = "test-support")]
pub mod test_support {
    pub use crate::bidder::strategy::{quote, select_bid};
}
