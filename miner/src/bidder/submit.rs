//! Build and submit a diamond bid against the expected chain head.

use super::strategy::{quote, select_bid};
use super::{lock_error, mint_action, pending_height, BidReceipt, DiamondBidder};
use crate::unix_now;
use base::types::{TxBuilder, TxProtocol, TX_TYPE_2};
use chain::HeadPosition;
use mainnet::production::{DiamondRound, HacdMint};
use mainnet::{CoinbaseTx, MainnetAction, TxRef};
use node::transactions::{SubmissionMode, TxSubmission};
use sys::{errc, Rerr, Ret};
use txpool::StoreOutcome;

impl DiamondBidder {
    pub(crate) fn place(&self, round: DiamondRound, mint: HacdMint) -> Ret<BidReceipt> {
        let mut active = self.serial.lock().map_err(|_| lock_error())?;
        let (head, current) = self
            .current_round()?
            .ok_or_else(|| errc("miner_bid_busy", "diamond round is temporarily unavailable"))?;
        if current != round
            || mint.d.number != round.number
            || mint.d.prev_hash != round.prev_hash
            || mint.d.address != self.config.reward
        {
            return Err(errc(
                "miner_bid_stale",
                "diamond proof does not match the current round and reward",
            ));
        }
        if self.node.transactions.maintained_heads().latest() != Some(head) {
            return Err(errc(
                "miner_bid_busy",
                "diamond bid pool maintenance is pending",
            ));
        }
        let height = pending_height(head)?;
        if height.is_multiple_of(5) {
            return Err(errc(
                "miner_bid_window",
                "diamond bidding is closed for the next block",
            ));
        }

        let candidates = self.round_candidates(round)?;
        if let Some(tx) = candidates
            .iter()
            .find(|tx| tx.tx().main() == self.address && mint_action(tx) == Some(&mint))
        {
            if self.node.node.production_parent()? != Some(head) {
                return Err(errc(
                    chain::codes::READ_HEAD_CHANGED,
                    "head changed during diamond bid lookup",
                ));
            }
            return Ok(BidReceipt {
                tx: tx.clone(),
                submission: TxSubmission {
                    stored: StoreOutcome::Duplicate,
                    relay: false,
                },
                relay: None,
            });
        }

        // A second proof is a fallback. Let the active bid alone compete.
        let mine = select_bid(&self.config, self.address, round, &candidates, &mut active);
        let opponent = candidates
            .first()
            .filter(|tx| mine.is_none() && tx.tx().main() != self.address)
            .map(|tx| tx.tx().fee());
        let fee = quote(&self.config, height, round, opponent)?.ok_or_else(|| {
            errc(
                "miner_bid_limit",
                "minimum diamond bid exceeds the configured maximum",
            )
        })?;
        let now = unix_now()?;
        let mut builder =
            TxBuilder::<MainnetAction, CoinbaseTx>::standard_by(TX_TYPE_2, self.address, fee, now)?;
        builder.push_action(MainnetAction::HacdMint(mint))?;
        self.check_parent(head)?;
        builder.fill_sign_account(&self.account, &mainnet::params::address_policy())?;
        let receipt = self.submit(
            head,
            builder.finalize(mainnet::params::address_policy().context())?,
            now,
        )?;
        if mine.is_none() && !matches!(receipt.submission.stored, StoreOutcome::NotStored(_)) {
            *active = Some((round, receipt.tx.id()));
        }
        Ok(receipt)
    }

    pub(super) fn check_parent(&self, head: HeadPosition) -> Rerr {
        if self.node.node.production_parent()? != Some(head) {
            return Err(errc(
                chain::codes::READ_HEAD_CHANGED,
                "diamond bid production parent changed",
            ));
        }
        Ok(())
    }

    pub(super) fn submit(&self, head: HeadPosition, tx: TxRef, now: u64) -> Ret<BidReceipt> {
        self.check_parent(head)?;
        let submission =
            self.node
                .transactions
                .submit_transaction_at(head, &tx, SubmissionMode::Relay, now)?;
        let relay = if submission.relay {
            self.relay
                .as_ref()
                .map(|relay| {
                    self.node
                        .node
                        .codec()
                        .bind_tx(tx.clone())
                        .map(|bound| relay.enqueue(bound))
                })
                .transpose()?
        } else {
            None
        };
        Ok(BidReceipt {
            tx,
            submission,
            relay,
        })
    }
}
