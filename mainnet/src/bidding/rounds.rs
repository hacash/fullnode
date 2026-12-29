//! Track bid windows, recent block arrivals and which deferred branches may replay.

use super::deferred::LowBidGroup;
use super::{BlockRef, MintAction};
use super::{DeferredId, DiamondBiddingInner, LOW_BID_CACHE_FULL_ERR};
use base::types::BlockView;
use chain::{AdmissionBlock, AdmissionDeferral};
use field::{Amount, Hash};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sys::{codes, errc, Ret};

impl<A: MintAction> DiamondBiddingInner<A> {
    pub(super) const LOW_BID_KEEP: Duration = Duration::from_secs(2400); // 40 min
    pub(super) const BLOCK_ARRIVE_KEEP: usize = 50;

    pub(super) fn new(max_shadow_len: usize) -> Self {
        let max_shadow_len = max_shadow_len.max(1);
        Self {
            clock: || {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            },
            latest: 0,
            books: BTreeMap::new(),
            low_bid_groups: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            replay_allow: BTreeMap::new(),
            block_arrive_time: BTreeMap::new(),
            block_arrive_order: VecDeque::new(),
            max_shadow_len,
            max_group_branches: max_shadow_len,
        }
    }

    pub(super) fn mark_block_arrival(&mut self, height: u64, hash: Hash, received_at: Option<u64>) {
        if height % 5 != 4 {
            return;
        }
        if self.block_arrive_time.contains_key(&hash) {
            return;
        }
        // Fast network sync keeps its original response timestamp.
        self.block_arrive_time
            .insert(hash, received_at.unwrap_or_else(self.clock));
        self.block_arrive_order.push_back(hash);
        while self.block_arrive_order.len() > Self::BLOCK_ARRIVE_KEEP {
            let Some(oldest) = self.block_arrive_order.pop_front() else {
                break;
            };
            self.block_arrive_time.remove(&oldest);
        }
    }

    pub(super) fn prev_block_arrive_time(&self, parent_hash: &Hash) -> u64 {
        self.block_arrive_time
            .get(parent_hash)
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn add_low_bid_root(
        &mut self,
        candidate: AdmissionBlock<BlockRef<A>>,
        root_fee: Amount,
        now: u64,
    ) -> Ret<AdmissionDeferral> {
        let height = candidate.block().header().height;
        match self.low_bid_groups.entry(height) {
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let group = entry.get_mut();
                if !group.add_root(candidate, root_fee, self.max_group_branches) {
                    return Err(errc(codes::LEDGER_RULE, LOW_BID_CACHE_FULL_ERR));
                }
                Ok(group.deferral(now))
            }
            std::collections::btree_map::Entry::Vacant(entry) => Ok(entry
                .insert(LowBidGroup::create(candidate, root_fee))
                .deferral(now)),
        }
    }

    /// Take at most one ready deferred group, the one at the lowest height.
    pub(super) fn take_next_deferred_group(
        &mut self,
        root_min: u64,
        head_max: u64,
    ) -> Option<LowBidGroup<A>> {
        self.low_bid_groups
            .retain(|_, group| group.height >= root_min && group.height <= head_max);
        let height = self.low_bid_groups.values().find_map(|group| {
            (group.deadline <= Instant::now() && !self.in_flight.contains_key(&group.height))
                .then_some(group.height)
        })?;
        self.low_bid_groups.remove(&height)
    }

    pub(super) fn allow_replay_batch(
        &mut self,
        id: DeferredId,
        candidates: &[Vec<AdmissionBlock<BlockRef<A>>>],
    ) {
        let hashes = candidates
            .iter()
            .flatten()
            .map(|candidate| candidate.block().hash())
            .collect::<BTreeSet<_>>();
        self.replay_allow.insert(id, hashes);
    }

    pub(super) fn clear_replay_batch(&mut self, id: DeferredId) {
        self.replay_allow.remove(&id);
    }

    pub(super) fn is_replay_allowed(&self, hash: &Hash) -> bool {
        self.replay_allow
            .values()
            .any(|hashes| hashes.contains(hash))
    }
}
