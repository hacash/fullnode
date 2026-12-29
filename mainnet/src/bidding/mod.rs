//! Mainnet diamond bid admission. The shared book tracks competing fees
//! and holds low-bid branches until they can be replayed or discarded.

mod admission;
mod deferred;
mod policy;
mod ranking;
mod rounds;

use deferred::LowBidGroup;
#[cfg(feature = "node")]
pub use policy::minimum_diamond_bid;
#[cfg(feature = "node")]
pub(crate) use policy::{check_minimum_bid, diamond_number};
pub use policy::{diamond_mint, MintAction};
use ranking::BiddingBook;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;
use std::time::Instant;

use chain::AdmissionBlock;
use field::{Address, Amount, Hash};

type BlockRef<A> = base::types::BlockRef<A, crate::CoinbaseTx>;

/// Low-bid tip held pending replay.
pub const LOW_BID_PENDING_ERR: &str = "mint.low_bid.pending";
/// No capacity left for another deferred root or branch.
pub const LOW_BID_CACHE_FULL_ERR: &str = "mint.low_bid.cache_full";

/// Deferred batches are identified by the root block height.
pub type DeferredId = u64;

struct DiamondBiddingInner<A> {
    // Local admission time is sampled under the book lock, independently of
    // the validation timestamp captured before trial execution or queueing.
    clock: fn() -> u64,
    latest: u32,
    books: BTreeMap<u32, BiddingBook>,
    low_bid_groups: BTreeMap<u64, LowBidGroup<A>>,
    /// Extracted batches stay out of the ready queue until the caller reports
    /// completion or returns them for another attempt.
    in_flight: BTreeMap<DeferredId, LowBidGroup<A>>,
    replay_allow: BTreeMap<DeferredId, BTreeSet<Hash>>,
    block_arrive_time: BTreeMap<Hash, u64>,
    block_arrive_order: VecDeque<Hash>,
    max_shadow_len: usize,
    max_group_branches: usize,
}

/// Shared state for transaction arrival, block admission and deferred replay.
pub struct DiamondBidding<A> {
    mainnet_history: bool,
    inner: Mutex<DiamondBiddingInner<A>>,
}

impl<A: MintAction> DiamondBidding<A> {
    pub(crate) fn new(max_shadow_len: usize, mainnet_history: bool) -> Self {
        Self {
            mainnet_history,
            inner: Mutex::new(DiamondBiddingInner::new(max_shadow_len)),
        }
    }

    #[cfg(feature = "node")]
    pub(crate) fn pending_count(&self) -> usize {
        let inner = self.inner.lock().expect("bidding book lock");
        inner
            .low_bid_groups
            .values()
            .chain(inner.in_flight.values())
            .flat_map(|group| &group.branches)
            .map(|branch| branch.blocks.len())
            .sum()
    }

    pub(crate) fn next_deferred_at(&self) -> Option<Instant> {
        let inner = self.inner.lock().expect("bidding book lock");
        inner
            .low_bid_groups
            .values()
            .filter(|group| !inner.in_flight.contains_key(&group.height))
            .map(|group| group.deadline)
            .min()
    }

    /// Record the mint bid extracted from an incoming transaction.
    pub fn record(
        &self,
        current_height: u64,
        tx_id: Hash,
        bidder: Address,
        fee: Amount,
        number: u32,
        now: u64,
    ) {
        self.inner.lock().expect("bidding book lock").record(
            current_height,
            tx_id,
            bidder,
            fee,
            number,
            now,
        );
    }

    #[cfg(feature = "node")]
    pub(crate) fn record_live(
        &self,
        current_height: u64,
        tx_id: Hash,
        bidder: Address,
        fee: Amount,
        number: u32,
    ) {
        let mut book = self.inner.lock().expect("bidding book lock");
        let now = (book.clock)();
        book.record(current_height, tx_id, bidder, fee, number, now);
    }

    pub(crate) fn mark_live_arrival(&self, height: u64, hash: Hash) {
        self.inner
            .lock()
            .expect("bidding book lock")
            .mark_block_arrival(height, hash, None);
    }

    pub(crate) fn mark_block_arrival_at(&self, height: u64, hash: Hash, received_at: u64) {
        self.inner
            .lock()
            .expect("bidding book lock")
            .mark_block_arrival(height, hash, Some(received_at));
    }

    pub(crate) fn drain_deferred(
        &self,
        root_min: u64,
        head_max: u64,
    ) -> Option<(DeferredId, Vec<Vec<AdmissionBlock<BlockRef<A>>>>)> {
        let mut inner = self.inner.lock().expect("bidding book lock");
        let group = inner.take_next_deferred_group(root_min, head_max)?;
        let id = group.height;
        let branches = group.replay_branches();
        let mut group_out = Vec::new();
        for branch in branches {
            group_out.push(branch.blocks);
        }
        inner.in_flight.insert(id, group);
        inner.allow_replay_batch(id, &group_out);
        Some((id, group_out))
    }

    pub(crate) fn complete_deferred_batch(&self, id: DeferredId, retry: bool) {
        let mut inner = self.inner.lock().expect("bidding book lock");
        let group = inner.in_flight.remove(&id);
        if let Some(group) = group.filter(|_| retry) {
            inner.low_bid_groups.insert(id, group);
        }
        inner.clear_replay_batch(id);
    }
}

#[cfg(feature = "test-support")]
impl<A: MintAction> DiamondBidding<A> {
    pub fn isolated(max_shadow_len: usize) -> Self {
        Self::new(max_shadow_len, true)
    }

    pub fn highest(
        &self,
        height: u64,
        number: u32,
        state: &dyn base::state::StateRead,
        arrival: u64,
    ) -> sys::Ret<Amount> {
        self.inner
            .lock()
            .unwrap()
            .highest(height, number, state, arrival)
    }

    pub fn remove_tx(&self, number: u32, tx_id: Hash) {
        self.inner.lock().unwrap().remove_tx(number, tx_id);
    }

    pub fn set_clock(&self, clock: fn() -> u64) {
        self.inner.lock().unwrap().clock = clock;
    }
    pub fn arrival(&self, hash: &Hash) -> u64 {
        self.inner.lock().unwrap().prev_block_arrive_time(hash)
    }
    pub fn arrival_count(&self) -> usize {
        self.inner.lock().unwrap().block_arrive_time.len()
    }
    pub fn record_arrival(&self, height: u64, hash: Hash, time: Option<u64>) {
        match time {
            Some(t) => self.mark_block_arrival_at(height, hash, t),
            None => self.mark_live_arrival(height, hash),
        }
    }
    pub fn set_deadline(&self, height: u64, deadline: Instant) {
        self.inner
            .lock()
            .unwrap()
            .low_bid_groups
            .get_mut(&height)
            .unwrap()
            .deadline = deadline;
    }
}
