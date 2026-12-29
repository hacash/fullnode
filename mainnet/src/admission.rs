use std::sync::Arc;

use base::consensus::BlockHistory;
use base::state::StateRead;
use base::types::BlockView;
use chain::{AdmissionBlock, AdmissionDecision, AdmissionHooks, DeferredBatch};
use sys::{codes, errc, Rerr, Ret};

use crate::bidding::DiamondBidding;
use crate::consensus::difficulty::HistoryTarget;
use crate::consensus::difficulty::{hash_bigger_than, DifficultyGnr};
use crate::{CoinbaseTx, MainnetAction, MintAction};
use base::types::BlockRef;

/// The mainnet admission hooks. One instance per node; the bidding book and
/// the difficulty generator are internal.
#[derive(Clone)]
pub struct MainnetHooks<A = MainnetAction> {
    bidding: Arc<DiamondBidding<A>>,
    difficulty: DifficultyGnr,
    target_interval: u64,
}

impl<A: MintAction> MainnetHooks<A> {
    /// Live hooks use the canonical branch supplied by Chain on arrival.
    pub fn live(mint: base::consensus::MintParams) -> Self {
        Self::with_history(mint, true)
    }

    /// A fresh bidding book with current placement rules from genesis.
    pub fn derived(mint: base::consensus::MintParams) -> Self {
        Self::with_history(mint, false)
    }

    fn with_history(mint: base::consensus::MintParams, mainnet_history: bool) -> Self {
        let max_shadow = mint.difficulty_group_blocks.saturating_mul(10).max(1) as usize;
        MainnetHooks {
            bidding: Arc::new(DiamondBidding::new(max_shadow, mainnet_history)),
            difficulty: DifficultyGnr::from_mint_params(&mint),
            target_interval: mint.each_block_target_time,
        }
    }

    /// The bidding book (host pipeline access: the deferred low-bid replay
    /// flow of the old node lives on it).
    pub fn bidding(&self) -> &Arc<DiamondBidding<A>> {
        &self.bidding
    }
}

impl<A: MintAction> AdmissionHooks<BlockRef<A, CoinbaseTx>> for MainnetHooks<A> {
    const SUPPORTS_DEFERRAL: bool = true;

    /// Old `check_block_arrive` + the arrival stamp.
    fn arrive(
        &self,
        block: &AdmissionBlock<BlockRef<A, CoinbaseTx>>,
        fast_sync: bool,
        _now: u64,
        canonical_history: Option<&dyn BlockHistory>,
    ) -> Rerr {
        if fast_sync {
            return Ok(());
        }
        let block = block.block();
        let header = block.header();
        let curhei = header.height;

        // Old `check_block_arrive_block`: pre-ASERT mainnet heights are
        // never difficulty-checked on arrival; ASERT heights are probed
        // ONLY when the block extends the canonical parent (side-branch
        // blocks keep their full before-execute check).
        if let Some(history) = canonical_history.filter(|_| self.difficulty.is_asert_height(curhei))
        {
            let parent = history.block_at_height(curhei - 1)?;
            if let Some(parent) = parent {
                if parent.hash() == header.prev_hash {
                    let target = self.difficulty.target_asert(
                        parent.header().difficulty,
                        curhei,
                        header.timestamp.value(),
                        history,
                    )?;
                    if target.num != header.difficulty {
                        return Err(errc(
                            codes::LEDGER_RULE,
                            format!(
                                "block found height {} PoW difficulty check failed: expected {} but got {}",
                                curhei, target.num, header.difficulty
                            ),
                        ));
                    }
                    let pow = block.hash();
                    if hash_bigger_than(pow.as_ref(), &target.hash) {
                        return Err(errc(
                            codes::LEDGER_RULE,
                            format!("block found height {} PoW hashrates check failed", curhei),
                        ));
                    }
                }
            }
        }

        // Old `HacashConsensus::check_block_arrive` tail: the %5==4
        // arrival stamp (admission book side effect).
        self.bidding.mark_live_arrival(curhei, block.hash());
        Ok(())
    }

    fn accepted_network_tip(&self, block: &BlockRef<A, CoinbaseTx>, received_at: u64) {
        // A peer may itself be far behind. Only backfill live bid timing for
        // a tip received within one target interval of its block timestamp.
        let header = block.header();
        if received_at != 0
            && received_at
                .checked_sub(header.timestamp.value())
                .is_some_and(|age| age <= self.target_interval)
        {
            self.bidding
                .mark_block_arrival_at(header.height, block.hash(), received_at);
        }
    }

    /// Old `check_block_admission` (low-bid tip-child fence + cache).
    fn admission(
        &self,
        block: &AdmissionBlock<BlockRef<A, CoinbaseTx>>,
        fast_sync: bool,
        now: u64,
    ) -> Ret<AdmissionDecision> {
        if fast_sync {
            return Ok(AdmissionDecision::Accept);
        }
        self.bidding.check_admission_at(block, now)
    }

    /// Old `check_block_after_execute`: the diamond highest-bid gate over
    /// the parent state.
    fn after_execute(
        &self,
        block: &AdmissionBlock<BlockRef<A, CoinbaseTx>>,
        _new_state: &dyn StateRead,
        parent_state: &dyn StateRead,
        fast_sync: bool,
        now: u64,
    ) -> Ret<AdmissionDecision> {
        if fast_sync {
            return Ok(AdmissionDecision::Accept);
        }
        self.bidding.check_highest_bid_at(block, parent_state, now)
    }

    fn next_deferred_at(&self) -> Option<std::time::Instant> {
        self.bidding.next_deferred_at()
    }

    fn take_deferred_batch(
        &self,
        min_height: u64,
        max_height: u64,
        _now: u64,
    ) -> Ret<Option<DeferredBatch<BlockRef<A, CoinbaseTx>>>> {
        Ok(self
            .bidding
            .drain_deferred(min_height, max_height)
            .map(|(id, candidates)| DeferredBatch { id, candidates }))
    }

    fn finish_deferred_batch(&self, id: u64, retry: bool) {
        self.bidding.complete_deferred_batch(id, retry);
    }
}
