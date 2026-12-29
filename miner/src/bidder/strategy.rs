//! Decide whether to raise a bid and recheck both the leader and our own transaction
//! before submission.

use super::{
    lock_error, mint_action, pending_height, production, BidConfig, BidReceipt, DiamondBidder,
};
use crate::unix_now;
use base::types::{TxBuilder, TxProtocol};
use field::{Address, Amount, AmtCpr, Hash};
use mainnet::production::DiamondRound;
use mainnet::{CoinbaseTx, MainnetAction, TxRef, HACD_MINT};
use sys::Ret;

impl DiamondBidder {
    pub fn step(&self) -> Ret<Option<BidReceipt>> {
        let mut active = self.serial.lock().map_err(|_| lock_error())?;
        let Some((head, round)) = self.current_round()? else {
            return Ok(None);
        };
        if self.node.transactions.maintained_heads().latest() != Some(head)
            || self.node.transactions.pool().count(HACD_MINT)? == 0
        {
            return Ok(None);
        }
        let height = pending_height(head)?;
        if height.is_multiple_of(5) {
            return Ok(None);
        }
        let candidates = self.round_candidates(round)?;
        let Some(mine) = select_bid(&self.config, self.address, round, &candidates, &mut active)
        else {
            return Ok(None);
        };
        let leader = &candidates[0];
        if leader.tx().main() == self.address || leader.tx().fee() >= &self.config.maximum {
            return Ok(None);
        }
        let Some(fee) = quote(&self.config, height, round, Some(leader.tx().fee()))? else {
            return Ok(None);
        };
        if fee <= *leader.tx().fee() || fee <= *mine.tx().fee() {
            return Ok(None);
        }

        let mut builder = TxBuilder::<MainnetAction, CoinbaseTx>::from_tx_ref(mine);
        builder.set_fee(fee)?;
        self.check_parent(head)?;
        builder.fill_sign_account(&self.account, &mainnet::params::address_policy())?;
        let tx = builder.finalize(mainnet::params::address_policy().context())?;
        let latest = self.round_candidates(round)?;
        if latest.first().is_none_or(|tx| tx.hash() != leader.hash())
            || !latest.iter().any(|tx| tx.hash() == mine.hash())
        {
            return Ok(None);
        }
        let now = unix_now()?;
        match self.submit(head, tx, now) {
            Ok(receipt) => Ok(Some(receipt)),
            Err(error) if chain::codes::is_read_race(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn round_candidates(&self, round: DiamondRound) -> Ret<Vec<TxRef>> {
        let pool = self.node.transactions.pool();
        let mut candidates = pool.candidates(HACD_MINT, usize::MAX)?;
        candidates.retain(|tx| {
            mint_action(tx).is_some_and(|mint| {
                mint.d.number == round.number && mint.d.prev_hash == round.prev_hash
            })
        });
        Ok(candidates)
    }
}

/// Both initial offers and replacements use the same compact fee bounds.
pub fn quote(
    config: &BidConfig,
    height: u64,
    round: DiamondRound,
    opponent: Option<&Amount>,
) -> Ret<Option<Amount>> {
    let minimum =
        production::minimum_diamond_bid(height, round.number.uint())?.max(config.minimum.clone());
    let maximum = &config.maximum;
    if minimum > *maximum {
        return Ok(None);
    }
    let Some(opponent) = opponent.filter(|fee| *fee >= &minimum) else {
        return Ok(Some(minimum));
    };
    if opponent >= maximum {
        return Ok(Some(maximum.clone()));
    }
    let step = config.step.clone().max(Amount::coin(1, 244));
    let fee = opponent.add_mode_u64(&step)?.compress(2, AmtCpr::Grow)?;
    Ok(Some(fee.min(maximum.clone())))
}

/// Keep the selected proof across fee replacements. On removal, use pool priority.
pub fn select_bid<'a>(
    config: &BidConfig,
    address: Address,
    round: DiamondRound,
    candidates: &'a [TxRef],
    active: &mut Option<(DiamondRound, Hash)>,
) -> Option<&'a TxRef> {
    let mut eligible = candidates.iter().filter(|tx| {
        tx.tx().main() == address
            && mint_action(tx).is_some_and(|mint| {
                mint.d.number == round.number
                    && mint.d.prev_hash == round.prev_hash
                    && config.bid_rewards().contains(&mint.d.address)
            })
    });
    if let Some((selected_round, id)) = *active {
        if selected_round == round {
            if let Some(tx) = eligible.clone().find(|tx| tx.id() == id) {
                return Some(tx);
            }
        }
    }
    let selected = eligible.next();
    *active = selected.map(|tx| (round, tx.id()));
    selected
}
