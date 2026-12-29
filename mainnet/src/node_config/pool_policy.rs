//! Mainnet transaction pool grouping, admission, rechecks and pruning.

use crate::bidding::{diamond_number, DiamondBidding};
use crate::{
    CoinbaseTx, HacashChain, HacashEngine, MintAction, HACD_MINT, MINIMUM_FEE_PURITY, NORMAL,
};
use base::corestate::CoreStateRead;
use base::types::TxProtocol;
use chain::{ChainReader, HeadPosition, ParentBind};
use field::{Address, Hash};
use node::transactions::PoolPolicy;
use std::sync::Arc;
use sys::{codes, errc, Rerr, Ret};
use txpool::TxGroupId;

#[derive(Clone, Copy, Debug)]
pub struct PoolPolicyConfig {
    pub minimum_fee_purity: u64,
    pub miner_reward: Option<Address>,
}

impl Default for PoolPolicyConfig {
    fn default() -> Self {
        Self {
            minimum_fee_purity: MINIMUM_FEE_PURITY,
            miner_reward: None,
        }
    }
}

pub struct HacashPoolPolicy<E: HacashEngine> {
    pub(super) reader: ChainReader<HacashChain<E>>,
    pub(super) bidding: Arc<DiamondBidding<E::Action>>,
    pub(super) config: PoolPolicyConfig,
}

fn pending_height(parent: ParentBind) -> Ret<u64> {
    parent.height.checked_add(1).ok_or_else(|| {
        errc(
            "chain_height_overflow",
            "selected head has no next block height",
        )
    })
}

fn eligible_bid<A: MintAction>(tx: &base::types::TxRef<A, CoinbaseTx>, height: u64) -> Ret<bool> {
    let Some(number) = diamond_number(tx) else {
        return Ok(false);
    };
    match crate::bidding::check_minimum_bid(height, tx.tx().fee(), number) {
        Ok(()) => Ok(true),
        Err(error) if error.is(codes::LEDGER_RULE) => Ok(false),
        Err(error) => Err(error),
    }
}

impl<E: HacashEngine> HacashPoolPolicy<E> {
    pub fn new(chain: &chain::Chain<HacashChain<E>>, config: PoolPolicyConfig) -> Self {
        Self {
            reader: chain.reader(),
            bidding: Arc::clone(chain.admission().bidding()),
            config,
        }
    }
}

impl<E: HacashEngine> PoolPolicy<HacashChain<E>> for HacashPoolPolicy<E> {
    fn group(&self, tx: &base::TxRefOf<E>) -> Ret<TxGroupId> {
        Ok(if diamond_number(tx).is_some() {
            HACD_MINT
        } else {
            NORMAL
        })
    }

    fn minimum_fee_purity(&self) -> u64 {
        self.config.minimum_fee_purity
    }

    fn trial_author(&self) -> Option<Address> {
        Some(self.config.miner_reward.unwrap_or_default())
    }

    fn checked(&self, tx: &base::TxRefOf<E>, head: HeadPosition, _now: u64) -> Rerr {
        let Some(number) = diamond_number(tx) else {
            return Ok(());
        };
        let height = pending_height(head.parent)?;
        if height.is_multiple_of(5) {
            return Err(errc(
                codes::LEDGER_RULE,
                "diamond bidding closes before heights divisible by five",
            ));
        }
        crate::bidding::check_minimum_bid(height, tx.tx().fee(), number)?;
        self.bidding.record_live(
            head.parent.height,
            tx.id(),
            tx.tx().main(),
            tx.tx().fee().clone(),
            number,
        );
        Ok(())
    }

    fn recheck_interval(&self, group: TxGroupId) -> Option<u64> {
        (group == NORMAL).then_some(11)
    }

    fn can_remove_after_recheck(&self, tx: &base::TxRefOf<E>) -> bool {
        tx.tx().ty() < 3
    }

    fn filter_candidates(
        &self,
        group: TxGroupId,
        parent: ParentBind,
        tx: &base::TxRefOf<E>,
    ) -> Ret<bool> {
        if group != HACD_MINT {
            return Ok(true);
        }
        let height = pending_height(parent)?;
        if !height.is_multiple_of(5) {
            return Ok(false);
        }
        eligible_bid(tx, height)
    }

    fn ready_group(&self) -> Option<TxGroupId> {
        Some(HACD_MINT)
    }

    fn filter_peer_ready(
        &self,
        group: TxGroupId,
        parent: ParentBind,
        tx: &base::TxRefOf<E>,
    ) -> Ret<bool> {
        if group != HACD_MINT {
            return Ok(false);
        }
        eligible_bid(tx, pending_height(parent)?)
    }

    fn should_prune(
        &self,
        group: TxGroupId,
        previous: Option<HeadPosition>,
        current: HeadPosition,
    ) -> bool {
        let height = current.parent.height;
        group == HACD_MINT
            && (height.is_multiple_of(5)
                || previous.is_some_and(|before| before.parent.height / 5 != height / 5))
    }

    fn prune(
        &self,
        group: TxGroupId,
        current: HeadPosition,
        txs: &[base::TxRefOf<E>],
    ) -> Ret<Vec<(Hash, Hash)>> {
        if group != HACD_MINT {
            return Ok(Vec::new());
        }
        let round = self.reader.with_head_state(|_, state| {
            let latest = CoreStateRead::wrap(state).latest_diamond()?;
            Ok(latest.unwrap_or_default().number.uint() + 1)
        })?;
        if round.position() != current {
            return Err(errc(
                chain::codes::READ_HEAD_CHANGED,
                "head changed during diamond pool cleanup",
            ));
        }
        Ok(txs
            .iter()
            .filter(|tx| diamond_number(tx) != Some(round.result))
            .map(|tx| (tx.id(), tx.hash()))
            .collect())
    }
}
