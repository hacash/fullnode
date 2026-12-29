//! One ranked book per diamond. Keep one bid per address, highest fee first.
//! A new bid with the same fee replaces the previous transaction.

use super::DiamondBiddingInner;
use base::corestate::CoreStateRead;
use base::state::StateRead;
use field::{Address, Amount, Hash};
use sys::Ret;

#[derive(Debug)]
struct BiddingRecord {
    active: bool,
    target_height: u64,
    received_at: u64,
    tx_id: Hash,
    bidder: Address,
    fee: Amount,
}

#[derive(Default)]
pub(super) struct BiddingBook {
    ranked_bids: Vec<BiddingRecord>,
}

impl<A> DiamondBiddingInner<A> {
    const DELAY_SECS: u64 = 10;
    const HACD_KEEP: usize = 10;
    const MAX_BIDDERS: usize = 50;

    pub(super) fn record(
        &mut self,
        current_height: u64,
        tx_id: Hash,
        bidder: Address,
        fee: Amount,
        number: u32,
        now: u64,
    ) {
        if number > self.latest {
            self.latest = number;
        }
        let record = BiddingRecord {
            active: true,
            target_height: current_height / 5 * 5 + 5,
            received_at: now,
            tx_id,
            bidder,
            fee,
        };
        let book = self.books.entry(number).or_default();
        if let Some(previous) = book.ranked_bids.iter_mut().find(|bid| bid.bidder == bidder) {
            if record.fee >= previous.fee {
                *previous = record;
            }
        } else {
            book.ranked_bids.push(record);
        }
        book.ranked_bids.sort_by(|a, b| {
            b.fee
                .cmp(&a.fee)
                .then_with(|| b.received_at.cmp(&a.received_at))
        });
        book.ranked_bids.truncate(Self::MAX_BIDDERS);
        self.trim_books();
    }

    /// Only consider bids received strictly before the delay cutoff.
    /// A removed bid still counts through its original target height.
    pub(super) fn highest(
        &self,
        height: u64,
        number: u32,
        parent_state: &dyn StateRead,
        parent_arrival: u64,
    ) -> Ret<Amount> {
        if parent_arrival == 0 {
            return Ok(Amount::zero());
        }
        let Some(book) = self.books.get(&number) else {
            return Ok(Amount::zero());
        };
        let cutoff = parent_arrival.saturating_sub(Self::DELAY_SECS);
        for bid in &book.ranked_bids {
            let eligible = height <= bid.target_height || bid.active;
            if bid.received_at < cutoff && eligible {
                let balance = CoreStateRead::wrap(parent_state).balance_hac(&bid.bidder)?;
                if balance >= bid.fee {
                    return Ok(bid.fee.clone());
                }
            }
        }
        Ok(Amount::zero())
    }

    pub(super) fn remove_tx(&mut self, number: u32, tx_id: Hash) {
        let Some(book) = self.books.get_mut(&number) else {
            return;
        };
        for bid in &mut book.ranked_bids {
            if bid.tx_id == tx_id {
                bid.active = false;
            }
        }
    }

    pub(super) fn roll(&mut self, number: u32) {
        if number > self.latest {
            self.latest = number;
        }
        self.trim_books();
    }

    fn trim_books(&mut self) {
        let keep_from = self.latest.saturating_sub(Self::HACD_KEEP as u32 - 1);
        self.books.retain(|num, _| *num >= keep_from);
    }
}
