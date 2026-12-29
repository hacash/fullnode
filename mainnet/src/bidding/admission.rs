//! Check the highest bid and hold low-bid shadow branches for later replay.

use super::policy::{check_diamond_bid, find_diamond_mint};
use super::{BlockRef, MintAction};
use super::{DiamondBidding, LOW_BID_CACHE_FULL_ERR};
use crate::consensus::difficulty::{hash_bigger_than, scaled_compact_hash};
use crate::params;
use base::state::StateRead;
use base::types::BlockView;
use chain::{AdmissionBlock, AdmissionDecision, AdmissionDeferral};
use sys::{codes, errc, Ret};

impl<A: MintAction> DiamondBidding<A> {
    pub(crate) fn check_admission_at(
        &self,
        block: &AdmissionBlock<BlockRef<A>>,
        now: u64,
    ) -> Ret<AdmissionDecision> {
        Ok(match self.hold_shadow_block(block, now)? {
            Some(hold) => AdmissionDecision::Defer(hold),
            None => AdmissionDecision::Accept,
        })
    }

    pub(crate) fn hold_shadow_block(
        &self,
        candidate: &AdmissionBlock<BlockRef<A>>,
        now: u64,
    ) -> Ret<Option<AdmissionDeferral>> {
        let mut inner = self.inner.lock().expect("bidding book lock");
        let block = candidate.block();
        let hash = block.hash();
        if inner.is_replay_allowed(&hash) {
            return Ok(None);
        }
        // A cached hash is not a decision. Only a child extending a current
        // shadow tip is held here. A resent root must execute and compare
        // the current bids again, without resetting its group's deadline.
        let prev = block.header().prev_hash;
        let max_len = inner.max_shadow_len;
        let max_branches = inner.max_group_branches;
        let Some(group) = inner
            .low_bid_groups
            .values_mut()
            .find(|group| group.matches_tip(&prev))
        else {
            return Ok(None);
        };
        let branch = group
            .branches
            .iter()
            .find(|branch| branch.tip_hash() == prev)
            .expect("matched shadow tip");
        let parent = branch.blocks.last().expect("shadow branch has a root");
        let height = block.header().height;
        if parent.block().header().height.checked_add(1) != Some(height) {
            return Err(errc(
                codes::LEDGER_RULE,
                "low-bid tip child height does not follow its parent",
            ));
        }
        let min_pow = scaled_compact_hash(branch.root_difficulty(), 4);
        if hash_bigger_than(hash.as_ref(), &min_pow) {
            return Err(errc(
                codes::LEDGER_RULE,
                "low-bid tip child PoW hash exceeds 4x root difficulty fence",
            ));
        }
        if !group.try_cache_child(candidate.clone(), max_len, max_branches) {
            return Err(errc(codes::LEDGER_RULE, LOW_BID_CACHE_FULL_ERR));
        }
        let hold = group.deferral(now);
        inner.mark_block_arrival(height, hash, None);
        Ok(Some(hold))
    }

    /// Check placement and minimum fee before consulting the local book.
    pub(crate) fn check_highest_bid_at(
        &self,
        candidate: &AdmissionBlock<BlockRef<A>>,
        prev_state: &dyn StateRead,
        now: u64,
    ) -> Ret<AdmissionDecision> {
        let block = candidate.block();
        let height = block.header().height;
        if !height.is_multiple_of(5) {
            return Ok(AdmissionDecision::Accept);
        }
        let Some(mint) = find_diamond_mint(block.block()) else {
            return Ok(AdmissionDecision::Accept);
        };
        check_diamond_bid(height, &mint, self.mainnet_history)?;
        let minimum_bid_after = params::MINIMUM_BID_AFTER;
        let number = mint.number;
        let offered_fee = mint.fee;
        let mut book = self.inner.lock().expect("bidding book lock");
        let parent_arrival = book.prev_block_arrive_time(&block.header().prev_hash);
        let highest_bid = book.highest(height, number, prev_state, parent_arrival)?;
        if offered_fee < highest_bid
            && number > minimum_bid_after
            && !book.is_replay_allowed(&block.hash())
        {
            let hold = book.add_low_bid_root(candidate.clone(), offered_fee, now)?;
            return Ok(AdmissionDecision::Defer(hold));
        }
        book.remove_tx(number, mint.tx_id);
        book.roll(number);
        Ok(AdmissionDecision::Accept)
    }
}
