//! A group holds competing branches for one deferred height. Its deadline
//! and replay ordering are independent of the live bid ranking.

use super::{BlockRef, MintAction};
use super::{DiamondBiddingInner, LOW_BID_PENDING_ERR};
use base::types::BlockView;
use chain::{AdmissionBlock, AdmissionDeferral};
use field::{Amount, Hash};
use std::time::Instant;

#[derive(Clone)]
pub(super) struct LowBidBranch<A> {
    root_fee: Amount,
    pub(super) blocks: Vec<AdmissionBlock<BlockRef<A>>>,
}

impl<A: MintAction> LowBidBranch<A> {
    fn create(root: AdmissionBlock<BlockRef<A>>, root_fee: Amount) -> Self {
        Self {
            root_fee,
            blocks: vec![root],
        }
    }

    fn len(&self) -> usize {
        self.blocks.len()
    }

    fn root_hash(&self) -> Hash {
        self.blocks[0].block().hash()
    }

    pub(super) fn root_difficulty(&self) -> u32 {
        self.blocks[0].block().header().difficulty
    }

    pub(super) fn tip_hash(&self) -> Hash {
        self.blocks
            .last()
            .expect("branch is never empty")
            .block()
            .hash()
    }

    fn contains(&self, hash: &Hash) -> bool {
        self.blocks.iter().any(|blk| blk.block().hash() == *hash)
    }

    fn parent_index(&self, prev: &Hash) -> Option<usize> {
        self.blocks
            .iter()
            .position(|blk| blk.block().hash() == *prev)
    }

    fn push_child(&mut self, blk: AdmissionBlock<BlockRef<A>>) {
        self.blocks.push(blk);
    }

    fn fork_from_parent(&self, parent_idx: usize, blk: AdmissionBlock<BlockRef<A>>) -> Self {
        let mut blocks = self.blocks[..=parent_idx].to_vec();
        blocks.push(blk);
        Self {
            root_fee: self.root_fee.clone(),
            blocks,
        }
    }
}

pub(super) struct LowBidGroup<A> {
    pub(super) height: u64,
    pub(super) deadline: Instant,
    pub(super) branches: Vec<LowBidBranch<A>>,
}

impl<A: MintAction> LowBidGroup<A> {
    pub(super) fn create(root: AdmissionBlock<BlockRef<A>>, root_fee: Amount) -> Self {
        Self {
            height: root.block().header().height,
            deadline: Instant::now() + DiamondBiddingInner::<A>::LOW_BID_KEEP,
            branches: vec![LowBidBranch::create(root, root_fee)],
        }
    }

    pub(super) fn has_hash(&self, hash: &Hash) -> bool {
        self.branches.iter().any(|branch| branch.contains(hash))
    }

    pub(super) fn deferral(&self, now: u64) -> AdmissionDeferral {
        let left = self.deadline.saturating_duration_since(Instant::now());
        AdmissionDeferral {
            id: self.height,
            retry_at: now.saturating_add(left.as_secs() + u64::from(left.subsec_nanos() != 0)),
            reason: LOW_BID_PENDING_ERR.to_owned(),
        }
    }

    pub(super) fn add_root(
        &mut self,
        root: AdmissionBlock<BlockRef<A>>,
        root_fee: Amount,
        max_branches: usize,
    ) -> bool {
        let hash = root.block().hash();
        if self.has_hash(&hash) {
            return true;
        }
        if self.branches.len() >= max_branches {
            return false;
        }
        self.branches.push(LowBidBranch::create(root, root_fee));
        true
    }

    pub(super) fn matches_tip(&self, prev: &Hash) -> bool {
        self.branches
            .iter()
            .any(|branch| branch.tip_hash() == *prev)
    }

    pub(super) fn try_cache_child(
        &mut self,
        blk: AdmissionBlock<BlockRef<A>>,
        max_len: usize,
        max_branches: usize,
    ) -> bool {
        let hash = blk.block().hash();
        if self.has_hash(&hash) {
            return true;
        }
        let prev = blk.block().header().prev_hash;
        for idx in 0..self.branches.len() {
            let Some(parent_idx) = self.branches[idx].parent_index(&prev) else {
                continue;
            };
            let next_len = parent_idx + 2;
            if next_len > max_len {
                return false;
            }
            if parent_idx + 1 == self.branches[idx].len() {
                self.branches[idx].push_child(blk);
            } else {
                if self.branches.len() >= max_branches {
                    return false;
                }
                let fork = self.branches[idx].fork_from_parent(parent_idx, blk);
                self.branches.push(fork);
            }
            return true;
        }
        false
    }

    /// Sorted branches, best first (old `replay_branches`): longest first,
    /// then highest root fee, then lowest root hash.
    pub(super) fn replay_branches(&self) -> Vec<LowBidBranch<A>> {
        let mut branches = self.branches.clone();
        branches.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| b.root_fee.cmp(&a.root_fee))
                .then_with(|| a.root_hash().as_ref().cmp(b.root_hash().as_ref()))
        });
        branches
    }
}
